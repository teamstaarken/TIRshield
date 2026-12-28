"""Pure-Python MSSQL TDS Pre-Login (0x12) & UDP 1434 SQL Server Browser client."""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass

from ..base import TLSInspectionResult

TDS_PRELOGIN = 0x12
TDS_REPLY = 0x04
ENCRYPT_OFF = 0x00
ENCRYPT_ON = 0x01
ENCRYPT_NOT_SUP = 0x02
ENCRYPT_REQ = 0x03

_ENCRYPT_LABELS = {
    ENCRYPT_OFF: "ENCRYPT_OFF (optional)",
    ENCRYPT_ON: "ENCRYPT_ON",
    ENCRYPT_NOT_SUP: "ENCRYPT_NOT_SUP (unsupported)",
    ENCRYPT_REQ: "ENCRYPT_REQ (forced)",
}


@dataclass
class MSSQLPreLoginInfo:
    version: str = ""
    encryption_flag: int = ENCRYPT_OFF
    encryption_label: str = "Unknown"
    instance_name: str = ""
    mars_enabled: bool = False
    banner: str = ""


def _build_prelogin_packet() -> bytes:
    # Option table: VERSION(0), ENCRYPTION(1), INSTOPT(2), THREADID(3), MARS(4), TERMINATOR(0xFF)
    options = [
        (0x00, 6),   # VERSION: 6 bytes
        (0x01, 1),   # ENCRYPTION: 1 byte
        (0x02, 1),   # INSTOPT: 1 byte (\x00)
        (0x03, 4),   # THREADID: 4 bytes
        (0x04, 1),   # MARS: 1 byte
    ]
    header_size = len(options) * 5 + 1
    table = bytearray()
    offset = header_size
    for opt_type, opt_len in options:
        table.extend(struct.pack("!BHH", opt_type, offset, opt_len))
        offset += opt_len
    table.append(0xFF)

    payload = bytearray(table)
    payload.extend(struct.pack("!BBBBH", 16, 0, 0, 0, 0))  # client version
    payload.append(ENCRYPT_OFF)
    payload.append(0x00)  # empty instance
    payload.extend(struct.pack("!I", 1))
    payload.append(0x00)

    total_len = 8 + len(payload)
    tds_header = struct.pack("!BBHHBB", TDS_PRELOGIN, 0x01, total_len, 0x0000, 0x00, 0x00)
    return tds_header + bytes(payload)


def parse_prelogin_response(data: bytes) -> MSSQLPreLoginInfo:
    info = MSSQLPreLoginInfo()
    if len(data) < 8:
        return info
    body = data[8:]
    pos = 0
    options: list[tuple[int, int, int]] = []
    while pos < len(body):
        tok = body[pos]
        if tok == 0xFF:
            break
        if pos + 5 > len(body):
            break
        _, opt_offset, opt_len = struct.unpack("!BHH", body[pos : pos + 5])
        options.append((tok, opt_offset, opt_len))
        pos += 5

    for tok, off, length in options:
        chunk = body[off : off + length]
        if tok == 0x00 and len(chunk) >= 4:
            major, minor, build = chunk[0], chunk[1], struct.unpack("!H", chunk[2:4])[0]
            info.version = f"{major}.{minor}.{build}"
            info.banner = f"Microsoft SQL Server TDS {info.version}"
        elif tok == 0x01 and chunk:
            info.encryption_flag = chunk[0]
            info.encryption_label = _ENCRYPT_LABELS.get(chunk[0], f"0x{chunk[0]:02x}")
        elif tok == 0x02 and chunk:
            info.instance_name = chunk.rstrip(b"\x00").decode("ascii", errors="replace")
        elif tok == 0x04 and chunk:
            info.mars_enabled = bool(chunk[0])
    return info


class MSSQLWireClient:
    """Lightweight MSSQL TDS Pre-Login and SQL Browser discovery client."""

    def __init__(self, host: str, port: int = 1433, timeout: float = 4.0) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout

    def prelogin(self) -> MSSQLPreLoginInfo:
        with socket.create_connection((self.host, self.port), timeout=self.timeout) as sock:
            sock.settimeout(self.timeout)
            sock.sendall(_build_prelogin_packet())
            hdr = sock.recv(8)
            if len(hdr) < 8:
                raise ConnectionError("Incomplete TDS pre-login reply")
            _, _, length, _, _, _ = struct.unpack("!BBHHBB", hdr)
            remaining = max(0, length - 8)
            rest = bytearray()
            while len(rest) < remaining:
                chunk = sock.recv(remaining - len(rest))
                if not chunk:
                    break
                rest.extend(chunk)
            return parse_prelogin_response(hdr + bytes(rest))

    def probe_tls(self) -> TLSInspectionResult:
        try:
            info = self.prelogin()
            if info.encryption_flag == ENCRYPT_NOT_SUP:
                return TLSInspectionResult(
                    supported=False,
                    required=False,
                    error="MSSQL TDS Pre-Login reported ENCRYPT_NOT_SUP",
                )
            required = info.encryption_flag in (ENCRYPT_ON, ENCRYPT_REQ)
            return TLSInspectionResult(
                supported=True,
                required=required,
                protocol_version="TDS-TLS",
                cipher_name=info.encryption_label,
                cipher_bits=128 if required else 0,
            )
        except Exception as exc:
            return TLSInspectionResult(supported=False, error=str(exc))

    def query_sql_browser(self) -> list[dict[str, str]]:
        """Send CLNT_UCAST_EX (0x02) on UDP 1434 to detect exposed SQL Server instances."""
        instances: list[dict[str, str]] = []
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.settimeout(min(self.timeout, 2.0))
                udp.sendto(b"\x02", (self.host, 1434))
                data, _ = udp.recvfrom(4096)
            if len(data) > 3 and data[0] == 0x05:
                text = data[3:].decode("ascii", errors="replace")
                for block in text.split(";;"):
                    if not block.strip():
                        continue
                    parts = block.split(";")
                    entry = {
                        parts[i]: parts[i + 1]
                        for i in range(0, len(parts) - 1, 2)
                        if parts[i]
                    }
                    if entry:
                        instances.append(entry)
        except OSError:
            pass
        return instances
