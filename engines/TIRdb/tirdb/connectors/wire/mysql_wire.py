"""Pure-Python MySQL & MariaDB v10 wire protocol client (handshake, TLS probe, auth, COM_QUERY)."""

from __future__ import annotations

import hashlib
import socket
import ssl
import struct
from dataclasses import dataclass
from typing import Any

from ..base import TLSInspectionResult, inspect_tls_socket

CLIENT_LONG_PASSWORD = 0x00000001
CLIENT_LONG_FLAG = 0x00000004
CLIENT_CONNECT_WITH_DB = 0x00000008
CLIENT_PROTOCOL_41 = 0x00000200
CLIENT_SSL = 0x00000800
CLIENT_SECURE_CONNECTION = 0x00008000
CLIENT_PLUGIN_AUTH = 0x00080000


@dataclass
class MySQLHandshake:
    protocol_version: int = 10
    server_version: str = ""
    is_mariadb: bool = False
    connection_id: int = 0
    capabilities: int = 0
    supports_ssl: bool = False
    auth_plugin: str = ""
    auth_scramble: bytes = b""


def _read_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Unexpected EOF from MySQL/MariaDB server")
        buf.extend(chunk)
    return bytes(buf)


def _read_packet(sock: socket.socket) -> tuple[int, bytes]:
    header = _read_exact(sock, 4)
    length = header[0] | (header[1] << 8) | (header[2] << 16)
    seq = header[3]
    payload = _read_exact(sock, length) if length else b""
    return seq, payload


def _write_packet(sock: socket.socket, seq: int, payload: bytes) -> None:
    length = len(payload)
    header = bytes((length & 0xFF, (length >> 8) & 0xFF, (length >> 16) & 0xFF, seq & 0xFF))
    sock.sendall(header + payload)


def _read_lenenc_int(data: bytes, pos: int) -> tuple[int | None, int]:
    first = data[pos]
    if first < 0xFB:
        return first, pos + 1
    if first == 0xFB:
        return None, pos + 1
    if first == 0xFC:
        return struct.unpack_from("<H", data, pos + 1)[0], pos + 3
    if first == 0xFD:
        val = data[pos + 1] | (data[pos + 2] << 8) | (data[pos + 3] << 16)
        return val, pos + 4
    return struct.unpack_from("<Q", data, pos + 1)[0], pos + 9


def _read_lenenc_str(data: bytes, pos: int) -> tuple[str | None, int]:
    length, pos = _read_lenenc_int(data, pos)
    if length is None:
        return None, pos
    return data[pos : pos + length].decode("utf-8", errors="replace"), pos + length


def _mysql_native_scramble(password: str, scramble: bytes) -> bytes:
    if not password:
        return b""
    pw_bytes = password.encode("utf-8")
    stage1 = hashlib.sha1(pw_bytes).digest()
    stage2 = hashlib.sha1(stage1).digest()
    challenge = hashlib.sha1(scramble[:20] + stage2).digest()
    return bytes(a ^ b for a, b in zip(stage1, challenge, strict=True))


def _caching_sha2_scramble(password: str, scramble: bytes) -> bytes:
    if not password:
        return b""
    pw_bytes = password.encode("utf-8")
    stage1 = hashlib.sha256(pw_bytes).digest()
    stage2 = hashlib.sha256(stage1).digest()
    challenge = hashlib.sha256(stage2 + scramble[:20]).digest()
    return bytes(a ^ b for a, b in zip(stage1, challenge, strict=True))


def parse_handshake(payload: bytes) -> MySQLHandshake:
    if not payload or payload[0] == 0xFF:
        msg = payload[9:].decode("utf-8", errors="replace") if len(payload) > 9 else "Server error"
        raise ConnectionError(f"MySQL handshake error: {msg}")

    hs = MySQLHandshake()
    hs.protocol_version = payload[0]
    nul_idx = payload.index(0, 1)
    hs.server_version = payload[1:nul_idx].decode("utf-8", errors="replace")
    hs.is_mariadb = "mariadb" in hs.server_version.lower()
    pos = nul_idx + 1
    hs.connection_id = struct.unpack_from("<I", payload, pos)[0]
    pos += 4
    part1 = payload[pos : pos + 8]
    pos += 9  # skip filler
    cap_low = struct.unpack_from("<H", payload, pos)[0]
    pos += 2
    cap_high = 0
    auth_len = 0
    part2 = b""
    if pos < len(payload):
        pos += 1  # charset
        pos += 2  # status flags
        cap_high = struct.unpack_from("<H", payload, pos)[0]
        pos += 2
        auth_len = payload[pos]
        pos += 1
        pos += 10  # reserved
    hs.capabilities = cap_low | (cap_high << 16)
    hs.supports_ssl = bool(hs.capabilities & CLIENT_SSL)

    if hs.capabilities & CLIENT_SECURE_CONNECTION and pos < len(payload):
        part2_len = max(13, auth_len - 8) if auth_len else 13
        part2 = payload[pos : pos + part2_len].rstrip(b"\x00")
        pos += part2_len
    hs.auth_scramble = part1 + part2

    if hs.capabilities & CLIENT_PLUGIN_AUTH and pos < len(payload):
        end = payload.find(b"\x00", pos)
        if end == -1:
            end = len(payload)
        hs.auth_plugin = payload[pos:end].decode("utf-8", errors="replace")
    return hs


class MySQLWireClient:
    """Lightweight MySQL/MariaDB protocol client."""

    def __init__(self, host: str, port: int = 3306, timeout: float = 4.0) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout
        self.sock: socket.socket | None = None
        self.handshake: MySQLHandshake | None = None

    def connect_handshake(self) -> MySQLHandshake:
        self.close()
        self.sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        self.sock.settimeout(self.timeout)
        _, payload = _read_packet(self.sock)
        self.handshake = parse_handshake(payload)
        return self.handshake

    def probe_tls(self) -> TLSInspectionResult:
        sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        try:
            sock.settimeout(self.timeout)
            _, payload = _read_packet(sock)
            hs = parse_handshake(payload)
            if not hs.supports_ssl:
                return TLSInspectionResult(supported=False, error="Server did not advertise CLIENT_SSL capability")
            flags = CLIENT_LONG_PASSWORD | CLIENT_LONG_FLAG | CLIENT_PROTOCOL_41 | CLIENT_SSL | CLIENT_SECURE_CONNECTION
            ssl_req = struct.pack("<II B 23s", flags, 16777216, 45, b"\x00" * 23)
            _write_packet(sock, 1, ssl_req)
            return inspect_tls_socket(sock, self.host, timeout=self.timeout)
        except Exception as exc:
            return TLSInspectionResult(supported=False, error=str(exc))
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def authenticate(
        self,
        username: str,
        password: str = "",
        database: str = "",
        use_tls: bool = False,
    ) -> tuple[bool, str]:
        hs = self.connect_handshake()
        assert self.sock is not None
        seq = 1
        flags = (
            CLIENT_LONG_PASSWORD
            | CLIENT_LONG_FLAG
            | CLIENT_PROTOCOL_41
            | CLIENT_SECURE_CONNECTION
            | CLIENT_PLUGIN_AUTH
        )
        if database:
            flags |= CLIENT_CONNECT_WITH_DB
        use_tls_active = bool(use_tls and hs.supports_ssl)
        if use_tls_active:
            flags |= CLIENT_SSL
            ssl_req = struct.pack("<II B 23s", flags, 16777216, 45, b"\x00" * 23)
            _write_packet(self.sock, seq, ssl_req)
            seq += 1
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            self.sock = ctx.wrap_socket(self.sock, server_hostname=self.host)

        plugin_str = hs.auth_plugin or "mysql_native_password"
        if plugin_str == "caching_sha2_password":
            auth_resp = _caching_sha2_scramble(password, hs.auth_scramble)
        else:
            auth_resp = _mysql_native_scramble(password, hs.auth_scramble)
        plugin_name = plugin_str.encode("utf-8") + b"\x00"
        packet = bytearray()
        packet.extend(struct.pack("<II B 23s", flags, 16777216, 45, b"\x00" * 23))
        packet.extend(username.encode("utf-8") + b"\x00")
        packet.append(len(auth_resp))
        packet.extend(auth_resp)
        if database:
            packet.extend(database.encode("utf-8") + b"\x00")
        packet.extend(plugin_name)
        _write_packet(self.sock, seq, bytes(packet))

        _, resp = _read_packet(self.sock)
        if not resp:
            return False, "Empty authentication response"
        if resp[0] == 0x00:
            return True, "Authenticated"
        if resp[0] == 0x01 and plugin_str == "caching_sha2_password":
            # Fast auth success (0x01 0x03) or full auth requested (0x01 0x04)
            if len(resp) >= 2 and resp[1] == 0x03:
                _, ok_pkt = _read_packet(self.sock)
                return (ok_pkt and ok_pkt[0] == 0x00), "Authenticated"
            if len(resp) >= 2 and resp[1] == 0x04 and use_tls_active:
                _write_packet(self.sock, seq + 2, password.encode("utf-8") + b"\x00")
                _, ok_pkt = _read_packet(self.sock)
                if ok_pkt and ok_pkt[0] == 0x00:
                    return True, "Authenticated"
                return False, ok_pkt[9:].decode("utf-8", errors="replace") if len(ok_pkt) > 9 else "caching_sha2_password rejected"
        if resp[0] == 0xFF:
            err_code = struct.unpack_from("<H", resp, 1)[0] if len(resp) >= 3 else 0
            msg = resp[9:].decode("utf-8", errors="replace") if len(resp) > 9 else resp[3:].decode("utf-8", errors="replace")
            return False, f"MySQL Error {err_code}: {msg}"
        if resp[0] == 0xFE:
            # AuthSwitchRequest fallback (supports mysql_native_password, caching_sha2_password, cleartext over TLS)
            plugin_end = resp.find(b"\x00", 1)
            new_plugin = resp[1:plugin_end].decode("utf-8", errors="replace") if plugin_end > 0 else ""
            new_scramble = resp[plugin_end + 1 :].rstrip(b"\x00") if plugin_end > 0 else b""
            if new_plugin == "mysql_native_password":
                _write_packet(self.sock, seq + 2, _mysql_native_scramble(password, new_scramble))
                _, resp2 = _read_packet(self.sock)
                if resp2 and resp2[0] == 0x00:
                    return True, "Authenticated"
                return False, resp2[9:].decode("utf-8", errors="replace") if len(resp2) > 9 else "Auth switch rejected"
            if new_plugin == "caching_sha2_password":
                _write_packet(self.sock, seq + 2, _caching_sha2_scramble(password, new_scramble))
                _, resp2 = _read_packet(self.sock)
                if resp2 and resp2[0] == 0x00:
                    return True, "Authenticated"
                if resp2 and resp2[0] == 0x01 and len(resp2) >= 2 and resp2[1] == 0x03:
                    _, ok_pkt = _read_packet(self.sock)
                    return bool(ok_pkt and ok_pkt[0] == 0x00), "Authenticated"
                if use_tls_active and resp2 and resp2[0] == 0x01 and len(resp2) >= 2 and resp2[1] == 0x04:
                    _write_packet(self.sock, seq + 4, password.encode("utf-8") + b"\x00")
                    _, ok_pkt = _read_packet(self.sock)
                    return bool(ok_pkt and ok_pkt[0] == 0x00), "Authenticated"
            return False, f"AuthSwitch requested unsupported plugin: {new_plugin}"
        return False, f"Unexpected auth marker 0x{resp[0]:02x}"

    def query(self, sql: str, max_rows: int = 200) -> tuple[list[str], list[tuple[Any, ...]], str]:
        if self.sock is None:
            return [], [], "Not connected"
        _write_packet(self.sock, 0, b"\x03" + sql.encode("utf-8"))
        _, first = _read_packet(self.sock)
        if not first:
            return [], [], "Empty response"
        if first[0] == 0xFF:
            err_code = struct.unpack_from("<H", first, 1)[0] if len(first) >= 3 else 0
            msg = first[9:].decode("utf-8", errors="replace") if len(first) > 9 else "Query error"
            return [], [], f"MySQL Error {err_code}: {msg}"
        if first[0] == 0x00:
            return [], [], ""

        col_count, _ = _read_lenenc_int(first, 0)
        if not col_count:
            return [], [], ""
        columns: list[str] = []
        for _ in range(col_count):
            _, col_pkt = _read_packet(self.sock)
            pos = 0
            for idx in range(5):
                val, pos = _read_lenenc_str(col_pkt, pos)
                if idx == 4:
                    columns.append(val or f"col_{len(columns)}")

        # EOF packet after column definitions (unless CLIENT_DEPRECATE_EOF)
        _, maybe_eof = _read_packet(self.sock)
        rows: list[tuple[Any, ...]] = []
        pkt = maybe_eof
        if pkt and pkt[0] == 0xFE and len(pkt) < 9:
            _, pkt = _read_packet(self.sock)

        while pkt and not (pkt[0] == 0xFE and len(pkt) < 9) and pkt[0] != 0xFF:
            if len(rows) < max_rows:
                pos = 0
                row_vals: list[Any] = []
                for _ in range(col_count):
                    val, pos = _read_lenenc_str(pkt, pos)
                    row_vals.append(val)
                rows.append(tuple(row_vals))
            _, pkt = _read_packet(self.sock)
        return columns, rows, ""

    def close(self) -> None:
        if self.sock is not None:
            try:
                _write_packet(self.sock, 0, b"\x01")
            except OSError:
                pass
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
