"""Pure-Python PostgreSQL v3.0 wire protocol client (SSLRequest, Startup, MD5/Cleartext/SCRAM, SimpleQuery)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import socket
import ssl
import struct
from typing import Any

from ..base import TLSInspectionResult, inspect_tls_socket

PG_PROTOCOL_V3 = 196608
PG_SSL_REQUEST_CODE = 80877103


def _read_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Unexpected EOF from PostgreSQL server")
        buf.extend(chunk)
    return bytes(buf)


def _read_pg_message(sock: socket.socket) -> tuple[str, bytes]:
    header = _read_exact(sock, 5)
    msg_type = chr(header[0])
    length = struct.unpack("!I", header[1:5])[0]
    body = _read_exact(sock, length - 4) if length > 4 else b""
    return msg_type, body


def _send_startup(sock: socket.socket, user: str, database: str) -> None:
    params = f"user\x00{user}\x00database\x00{database or user}\x00\x00".encode("utf-8")
    total_len = 4 + 4 + len(params)
    sock.sendall(struct.pack("!II", total_len, PG_PROTOCOL_V3) + params)


def _send_password(sock: socket.socket, payload: bytes) -> None:
    sock.sendall(b"p" + struct.pack("!I", 4 + len(payload)) + payload)


def _parse_error_body(body: bytes) -> str:
    fields: dict[str, str] = {}
    pos = 0
    while pos < len(body):
        code = chr(body[pos])
        pos += 1
        if code == "\x00":
            break
        end = body.find(b"\x00", pos)
        if end == -1:
            break
        fields[code] = body[pos:end].decode("utf-8", errors="replace")
        pos = end + 1
    msg = fields.get("M", "PostgreSQL error")
    detail = fields.get("D", "")
    sqlstate = fields.get("C", "")
    parts = [p for p in (sqlstate, msg, detail) if p]
    return " | ".join(parts)


class PostgresWireClient:
    """Lightweight PostgreSQL v3.0 wire protocol client."""

    def __init__(self, host: str, port: int = 5432, timeout: float = 4.0) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout
        self.sock: socket.socket | None = None
        self.server_params: dict[str, str] = {}

    def probe_tls(self) -> TLSInspectionResult:
        sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        try:
            sock.settimeout(self.timeout)
            sock.sendall(struct.pack("!II", 8, PG_SSL_REQUEST_CODE))
            reply = sock.recv(1)
            if reply == b"S":
                return inspect_tls_socket(sock, self.host, timeout=self.timeout)
            return TLSInspectionResult(supported=False, error="Server declined SSLRequest ('N')")
        except Exception as exc:
            return TLSInspectionResult(supported=False, error=str(exc))
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def probe_auth_methods(self, username: str = "postgres", database: str = "postgres") -> tuple[list[str], bool, str]:
        """Connect up to Authentication* message to detect auth mechanism and trust/no-auth access."""
        sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        mechanisms: list[str] = []
        try:
            sock.settimeout(self.timeout)
            _send_startup(sock, username, database)
            while True:
                msg_type, body = _read_pg_message(sock)
                if msg_type == "E":
                    return mechanisms, False, _parse_error_body(body)
                if msg_type == "R":
                    auth_type = struct.unpack("!I", body[:4])[0]
                    if auth_type == 0:
                        mechanisms.append("trust/unauthenticated")
                        return mechanisms, True, ""
                    if auth_type == 3:
                        mechanisms.append("password (cleartext)")
                        return mechanisms, False, ""
                    if auth_type == 5:
                        mechanisms.append("md5")
                        return mechanisms, False, ""
                    if auth_type == 10:
                        raw_mechs = [
                            m.decode("utf-8", errors="replace")
                            for m in body[4:].split(b"\x00")
                            if m
                        ]
                        mechanisms.extend(raw_mechs or ["SCRAM-SHA-256"])
                        return mechanisms, False, ""
                    mechanisms.append(f"auth_code_{auth_type}")
                    return mechanisms, False, ""
                if msg_type == "Z":
                    return mechanisms, True, ""
        except Exception as exc:
            return mechanisms, False, str(exc)
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def connect(
        self,
        username: str,
        password: str = "",
        database: str = "postgres",
        use_tls: bool = False,
    ) -> tuple[bool, str]:
        self.close()
        self.sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        self.sock.settimeout(self.timeout)
        if use_tls:
            self.sock.sendall(struct.pack("!II", 8, PG_SSL_REQUEST_CODE))
            if self.sock.recv(1) == b"S":
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                self.sock = ctx.wrap_socket(self.sock, server_hostname=self.host)

        _send_startup(self.sock, username, database)
        scram_nonce = ""
        client_first_bare = ""

        while True:
            msg_type, body = _read_pg_message(self.sock)
            if msg_type == "E":
                return False, _parse_error_body(body)
            if msg_type == "S":
                parts = body.split(b"\x00")
                if len(parts) >= 2:
                    self.server_params[parts[0].decode("utf-8", errors="replace")] = parts[1].decode(
                        "utf-8", errors="replace"
                    )
            elif msg_type == "Z":
                return True, "Authenticated"
            elif msg_type == "R":
                auth_type = struct.unpack("!I", body[:4])[0]
                if auth_type == 0:
                    continue
                if auth_type == 3:
                    _send_password(self.sock, password.encode("utf-8") + b"\x00")
                elif auth_type == 5:
                    salt = body[4:8]
                    inner = hashlib.md5((password + username).encode("utf-8")).hexdigest().encode("ascii")
                    digest = b"md5" + hashlib.md5(inner + salt).hexdigest().encode("ascii") + b"\x00"
                    _send_password(self.sock, digest)
                elif auth_type == 10:
                    scram_nonce = base64.b64encode(os.urandom(18)).decode("ascii")
                    client_first_bare = f"n={username},r={scram_nonce}"
                    client_first = f"n,,{client_first_bare}".encode("utf-8")
                    mech = b"SCRAM-SHA-256\x00"
                    sasl_init = mech + struct.pack("!I", len(client_first)) + client_first
                    _send_password(self.sock, sasl_init)
                elif auth_type == 11:
                    server_first = body[4:].decode("utf-8", errors="replace")
                    attrs = dict(item.split("=", 1) for item in server_first.split(",") if "=" in item)
                    r_nonce = attrs["r"]
                    salt = base64.b64decode(attrs["s"])
                    iters = int(attrs["i"])
                    salted_pw = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters)
                    client_key = hmac.new(salted_pw, b"Client Key", hashlib.sha256).digest()
                    stored_key = hashlib.sha256(client_key).digest()
                    client_final_no_proof = f"c=biws,r={r_nonce}"
                    auth_msg = f"{client_first_bare},{server_first},{client_final_no_proof}".encode("utf-8")
                    client_sig = hmac.new(stored_key, auth_msg, hashlib.sha256).digest()
                    proof = bytes(a ^ b for a, b in zip(client_key, client_sig, strict=True))
                    final_msg = f"{client_final_no_proof},p={base64.b64encode(proof).decode('ascii')}".encode(
                        "utf-8"
                    )
                    _send_password(self.sock, final_msg)
                elif auth_type == 12:
                    continue
                else:
                    return False, f"Unsupported PostgreSQL auth code: {auth_type}"

    def query(self, sql: str, max_rows: int = 200) -> tuple[list[str], list[tuple[Any, ...]], str]:
        if self.sock is None:
            return [], [], "Not connected"
        payload = sql.encode("utf-8") + b"\x00"
        self.sock.sendall(b"Q" + struct.pack("!I", 4 + len(payload)) + payload)

        columns: list[str] = []
        rows: list[tuple[Any, ...]] = []
        errors: list[str] = []

        while True:
            msg_type, body = _read_pg_message(self.sock)
            if msg_type == "T":
                col_count = struct.unpack_from("!H", body, 0)[0]
                pos = 2
                columns = []
                for _ in range(col_count):
                    end = body.find(b"\x00", pos)
                    columns.append(body[pos:end].decode("utf-8", errors="replace"))
                    pos = end + 1 + 18
            elif msg_type == "D":
                if len(rows) < max_rows:
                    col_count = struct.unpack_from("!H", body, 0)[0]
                    pos = 2
                    vals: list[Any] = []
                    for _ in range(col_count):
                        flen = struct.unpack_from("!i", body, pos)[0]
                        pos += 4
                        if flen == -1:
                            vals.append(None)
                        else:
                            vals.append(body[pos : pos + flen].decode("utf-8", errors="replace"))
                            pos += flen
                    rows.append(tuple(vals))
            elif msg_type == "E":
                errors.append(_parse_error_body(body))
            elif msg_type == "Z":
                break
        return columns, rows, "; ".join(errors)

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.sendall(b"X\x00\x00\x00\x04")
            except OSError:
                pass
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
