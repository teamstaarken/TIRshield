"""Pure-Python MongoDB BSON codec, SCRAM-SHA-256 auth, and OP_MSG / OP_QUERY wire protocol client."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import socket
import ssl
import struct
from typing import Any

OP_REPLY = 1
OP_QUERY = 2004
OP_MSG = 2013


def bson_encode_document(doc: dict[str, Any]) -> bytes:
    body = bytearray()
    for key, val in doc.items():
        k_bytes = key.encode("utf-8") + b"\x00"
        if val is None:
            body.append(0x0A)
            body.extend(k_bytes)
        elif isinstance(val, bool):
            body.append(0x08)
            body.extend(k_bytes)
            body.append(1 if val else 0)
        elif isinstance(val, int):
            if -2147483648 <= val <= 2147483647:
                body.append(0x10)
                body.extend(k_bytes)
                body.extend(struct.pack("<i", val))
            else:
                body.append(0x12)
                body.extend(k_bytes)
                body.extend(struct.pack("<q", val))
        elif isinstance(val, float):
            body.append(0x01)
            body.extend(k_bytes)
            body.extend(struct.pack("<d", val))
        elif isinstance(val, str):
            encoded = val.encode("utf-8") + b"\x00"
            body.append(0x02)
            body.extend(k_bytes)
            body.extend(struct.pack("<i", len(encoded)))
            body.extend(encoded)
        elif isinstance(val, bytes):
            body.append(0x05)
            body.extend(k_bytes)
            body.extend(struct.pack("<iB", len(val), 0))
            body.extend(val)
        elif isinstance(val, dict):
            sub = bson_encode_document(val)
            body.append(0x03)
            body.extend(k_bytes)
            body.extend(sub)
        elif isinstance(val, (list, tuple)):
            arr_doc = {str(i): item for i, item in enumerate(val)}
            sub = bson_encode_document(arr_doc)
            body.append(0x04)
            body.extend(k_bytes)
            body.extend(sub)
        else:
            encoded = str(val).encode("utf-8") + b"\x00"
            body.append(0x02)
            body.extend(k_bytes)
            body.extend(struct.pack("<i", len(encoded)))
            body.extend(encoded)
    body.append(0x00)
    return struct.pack("<i", 4 + len(body)) + bytes(body)


def bson_decode_document(data: bytes, offset: int = 0) -> tuple[dict[str, Any], int]:
    total_len = struct.unpack_from("<i", data, offset)[0]
    end = offset + total_len
    pos = offset + 4
    doc: dict[str, Any] = {}
    while pos < end - 1:
        btype = data[pos]
        pos += 1
        if btype == 0x00:
            break
        nul = data.index(b"\x00", pos)
        key = data[pos:nul].decode("utf-8", errors="replace")
        pos = nul + 1
        if btype == 0x01:
            doc[key] = struct.unpack_from("<d", data, pos)[0]
            pos += 8
        elif btype == 0x02:
            slen = struct.unpack_from("<i", data, pos)[0]
            pos += 4
            doc[key] = data[pos : pos + slen - 1].decode("utf-8", errors="replace")
            pos += slen
        elif btype == 0x03:
            sub, pos = bson_decode_document(data, pos)
            doc[key] = sub
        elif btype == 0x04:
            sub, pos = bson_decode_document(data, pos)
            doc[key] = [sub[str(i)] for i in range(len(sub))]
        elif btype == 0x05:
            blen = struct.unpack_from("<i", data, pos)[0]
            doc[key] = data[pos + 5 : pos + 5 + blen]
            pos += 5 + blen
        elif btype == 0x07:
            doc[key] = data[pos : pos + 12].hex()
            pos += 12
        elif btype == 0x08:
            doc[key] = bool(data[pos])
            pos += 1
        elif btype == 0x09:
            doc[key] = struct.unpack_from("<q", data, pos)[0]
            pos += 8
        elif btype == 0x0A:
            doc[key] = None
        elif btype == 0x10:
            doc[key] = struct.unpack_from("<i", data, pos)[0]
            pos += 4
        elif btype == 0x11:
            doc[key] = struct.unpack_from("<Q", data, pos)[0]
            pos += 8
        elif btype == 0x12:
            doc[key] = struct.unpack_from("<q", data, pos)[0]
            pos += 8
        else:
            break
    return doc, end


def _read_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Unexpected EOF from MongoDB server")
        buf.extend(chunk)
    return bytes(buf)


class MongoWireClient:
    """Lightweight MongoDB OP_MSG wire protocol client."""

    def __init__(self, host: str, port: int = 27017, timeout: float = 4.0, use_tls: bool = False) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout
        self.use_tls = use_tls
        self.sock: socket.socket | None = None
        self._req_id = 1

    def connect(self) -> None:
        self.close()
        raw = socket.create_connection((self.host, self.port), timeout=self.timeout)
        raw.settimeout(self.timeout)
        if self.use_tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            self.sock = ctx.wrap_socket(raw, server_hostname=self.host)
        else:
            self.sock = raw

    def run_command(self, command: dict[str, Any], database: str = "admin") -> dict[str, Any]:
        if self.sock is None:
            self.connect()
        assert self.sock is not None
        cmd = dict(command)
        cmd.setdefault("$db", database)
        bson_body = bson_encode_document(cmd)
        payload = struct.pack("<IB", 0, 0) + bson_body
        self._req_id += 1
        header = struct.pack("<iiii", 16 + len(payload), self._req_id, 0, OP_MSG)
        self.sock.sendall(header + payload)

        resp_hdr = _read_exact(self.sock, 16)
        msg_len, _, _, op_code = struct.unpack("<iiii", resp_hdr)
        resp_body = _read_exact(self.sock, msg_len - 16)

        if op_code == OP_MSG:
            # Skip flagBits(4) + kind(1)
            doc, _ = bson_decode_document(resp_body, 5)
            return doc
        if op_code == OP_REPLY:
            # Skip responseFlags(4)+cursorID(8)+startingFrom(4)+numberReturned(4) = 20
            doc, _ = bson_decode_document(resp_body, 20)
            return doc
        return {"ok": 0, "errmsg": f"Unsupported MongoDB opcode {op_code}"}

    def authenticate_scram_sha256(
        self, username: str, password: str, auth_db: str = "admin"
    ) -> tuple[bool, str]:
        """Authenticate cleanly using SCRAM-SHA-256 over MongoDB OP_MSG saslStart/saslContinue."""
        if not username:
            return False, "Empty username"
        nonce = base64.b64encode(os.urandom(18)).decode("ascii")
        clean_user = username.replace("=", "=3D").replace(",", "=2C")
        client_first_bare = f"n={clean_user},r={nonce}"
        client_first = f"n,,{client_first_bare}".encode("utf-8")

        start_res = self.run_command(
            {
                "saslStart": 1,
                "mechanism": "SCRAM-SHA-256",
                "payload": client_first,
                "autoAuthorize": 1,
            },
            database=auth_db,
        )
        if not start_res.get("ok"):
            return False, str(start_res.get("errmsg", "saslStart failed"))

        raw_payload = start_res.get("payload", b"")
        server_first = (
            raw_payload.decode("utf-8", errors="replace")
            if isinstance(raw_payload, bytes)
            else str(raw_payload)
        )
        attrs = dict(item.split("=", 1) for item in server_first.split(",") if "=" in item)
        r_nonce = attrs.get("r", "")
        salt = base64.b64decode(attrs.get("s", ""))
        iters = int(attrs.get("i", "10000"))

        salted_pw = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters)
        client_key = hmac.new(salted_pw, b"Client Key", hashlib.sha256).digest()
        stored_key = hashlib.sha256(client_key).digest()
        client_final_no_proof = f"c=biws,r={r_nonce}"
        auth_msg = f"{client_first_bare},{server_first},{client_final_no_proof}".encode("utf-8")
        client_sig = hmac.new(stored_key, auth_msg, hashlib.sha256).digest()
        proof = bytes(a ^ b for a, b in zip(client_key, client_sig, strict=True))
        client_final = f"{client_final_no_proof},p={base64.b64encode(proof).decode('ascii')}".encode("utf-8")

        cont1 = self.run_command(
            {
                "saslContinue": 1,
                "conversationId": start_res.get("conversationId", 1),
                "payload": client_final,
            },
            database=auth_db,
        )
        if not cont1.get("ok"):
            return False, str(cont1.get("errmsg", "SCRAM-SHA-256 authentication rejected"))
        if not cont1.get("done"):
            cont2 = self.run_command(
                {
                    "saslContinue": 1,
                    "conversationId": cont1.get("conversationId", start_res.get("conversationId", 1)),
                    "payload": b"",
                },
                database=auth_db,
            )
            if not cont2.get("ok"):
                return False, str(cont2.get("errmsg", "SCRAM finalization rejected"))
        return True, "Authenticated via SCRAM-SHA-256"

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
