"""Pure-Python Oracle TNS protocol listener probe client."""

from __future__ import annotations

import re
import socket
import struct
from dataclasses import dataclass

TNS_CONNECT = 1
TNS_ACCEPT = 2
TNS_ACK = 3
TNS_REFUSE = 4
TNS_REDIRECT = 5
TNS_DATA = 6
TNS_RESEND = 11


@dataclass
class OracleTNSProbeResult:
    reachable: bool = False
    packet_type: int = 0
    tns_version: str = ""
    listener_banner: str = ""
    accepted: bool = False
    refused_reason: str = ""
    unauth_command_exposed: bool = False


def build_tns_connect_packet(connect_data: str) -> bytes:
    data_bytes = connect_data.encode("ascii", errors="ignore")
    header_len = 58
    total_len = header_len + len(data_bytes)
    header = struct.pack(
        "!HHBBHHHHHHHHHHIIII",
        total_len,   # packet length
        0,           # packet checksum
        TNS_CONNECT, # packet type
        0,           # reserved
        0,           # header checksum
        318,         # version (TNS 318 = 19c/21c compatible)
        300,         # compatible version
        0x0001,      # service options
        8192,        # SDU size
        65535,       # max TDU size
        0x4F98,      # NT protocol characteristics
        0,           # line turnaround
        1,           # value of 1 in hardware
        len(data_bytes),
        header_len,
        0,           # cross facility item 1
        0,           # cross facility item 2
        0,           # connect flags
    )
    # Pad header to exact 58 bytes (header above is 2+2+1+1+2 + 10*2 + 4*4 = 44 bytes -> pad 14 bytes)
    padded_header = header + (b"\x00" * (header_len - len(header)))
    return padded_header + data_bytes


class OracleWireClient:
    """Lightweight Oracle TNS protocol listener probe client."""

    def __init__(self, host: str, port: int = 1521, timeout: float = 4.0) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout

    def _send_tns(self, connect_data: str) -> tuple[int, str]:
        pkt = build_tns_connect_packet(connect_data)
        with socket.create_connection((self.host, self.port), timeout=self.timeout) as sock:
            sock.settimeout(self.timeout)
            sock.sendall(pkt)
            hdr = sock.recv(8)
            if len(hdr) < 8:
                raise ConnectionError("Incomplete Oracle TNS header")
            pkt_len, _, pkt_type, _, _ = struct.unpack("!HHBBH", hdr)
            remaining = max(0, pkt_len - 8)
            body = bytearray()
            while len(body) < remaining:
                chunk = sock.recv(remaining - len(body))
                if not chunk:
                    break
                body.extend(chunk)
            text = bytes(body).decode("utf-8", errors="replace")
            return pkt_type, text

    def probe_listener(self, service_name: str = "ORCL") -> OracleTNSProbeResult:
        result = OracleTNSProbeResult()
        connect_str = (
            f"(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST={self.host})(PORT={self.port}))"
            f"(CONNECT_DATA=(SERVICE_NAME={service_name})(CID=(PROGRAM=tirdb))))"
        )
        try:
            pkt_type, body_text = self._send_tns(connect_str)
            result.reachable = True
            result.packet_type = pkt_type
            if pkt_type == TNS_ACCEPT:
                result.accepted = True
                result.listener_banner = "TNS_ACCEPT"
            elif pkt_type == TNS_REFUSE:
                result.refused_reason = body_text.strip()
                result.listener_banner = f"TNS_REFUSE: {body_text[:120]}"
            elif pkt_type == TNS_RESEND:
                result.listener_banner = "TNS_RESEND"

            # Probe unauthenticated listener version command (classic listener exposure check)
            try:
                cmd_type, cmd_body = self._send_tns("(CONNECT_DATA=(COMMAND=version))")
                ver_match = re.search(r"Version\s+([0-9]+(?:\.[0-9]+)+)", cmd_body, re.IGNORECASE)
                if ver_match:
                    result.tns_version = ver_match.group(1)
                    result.unauth_command_exposed = True
                elif cmd_type == TNS_ACCEPT or "VSNNUM" in cmd_body:
                    result.unauth_command_exposed = True
                    vsn = re.search(r"VSNNUM=([0-9]+)", cmd_body)
                    if vsn:
                        result.tns_version = f"VSNNUM:{vsn.group(1)}"
            except Exception:
                pass
        except Exception as exc:
            result.refused_reason = str(exc)
        return result

    def discover_services(self, candidates: tuple[str, ...] = ("ORCL", "XE", "ORCLCDB", "FREE", "PROD")) -> list[str]:
        """Safely probe common Oracle SID/SERVICE_NAME identifiers accepted by TNS Listener."""
        found: list[str] = []
        for svc in candidates:
            try:
                connect_str = (
                    f"(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST={self.host})(PORT={self.port}))"
                    f"(CONNECT_DATA=(SERVICE_NAME={svc})(CID=(PROGRAM=tirdb))))"
                )
                pkt_type, body_text = self._send_tns(connect_str)
                if pkt_type == TNS_ACCEPT or ("ERR=12514" not in body_text and "ERR=12505" not in body_text and pkt_type != 0):
                    found.append(svc)
            except Exception:
                continue
        return found
