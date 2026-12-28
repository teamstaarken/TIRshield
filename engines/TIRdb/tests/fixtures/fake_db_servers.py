"""Real localhost TCP/TLS synthetic vulnerable and hardened database protocol servers for QA integration tests."""

from __future__ import annotations

import datetime
import socket
import ssl
import struct
import threading
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from tirdb.connectors.wire.mongo_wire import OP_MSG, bson_decode_document, bson_encode_document
from tirdb.connectors.wire.mssql_wire import ENCRYPT_OFF, ENCRYPT_REQ, TDS_REPLY
from tirdb.connectors.wire.mysql_wire import CLIENT_PLUGIN_AUTH, CLIENT_PROTOCOL_41, CLIENT_SECURE_CONNECTION, CLIENT_SSL
from tirdb.connectors.wire.oracle_wire import TNS_ACCEPT, TNS_REFUSE
from tirdb.connectors.wire.postgres_wire import PG_SSL_REQUEST_CODE


def generate_self_signed_cert(cert_dir: Path, hostname: str = "127.0.0.1") -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost")]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_dir.mkdir(parents=True, exist_ok=True)
    cert_path = cert_dir / "server.crt"
    key_path = cert_dir / "server.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


class _BaseFakeTCPServer:
    def __init__(self, cert_files: tuple[Path, Path] | None = None) -> None:
        self.cert_files = cert_files
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self.port: int = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)

    def start(self) -> int:
        self._thread.start()
        return self.port

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
                threading.Thread(target=self._handle_safe, args=(conn,), daemon=True).start()
            except TimeoutError:
                continue
            except OSError:
                break

    def _handle_safe(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(3.0)
            self.handle_client(conn)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def handle_client(self, conn: socket.socket) -> None:
        raise NotImplementedError

    def _wrap_tls(self, conn: socket.socket) -> ssl.SSLSocket:
        assert self.cert_files is not None
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(self.cert_files[0]), keyfile=str(self.cert_files[1]))
        return ctx.wrap_socket(conn, server_side=True)


def _mysql_lenenc_str(val: str | None) -> bytes:
    if val is None:
        return b"\xfb"
    b = val.encode("utf-8")
    n = len(b)
    if n < 0xFB:
        return bytes([n]) + b
    return b"\xfc" + struct.pack("<H", n) + b


def _mysql_send(conn: socket.socket, seq: int, payload: bytes) -> None:
    l = len(payload)
    hdr = bytes((l & 0xFF, (l >> 8) & 0xFF, (l >> 16) & 0xFF, seq & 0xFF))
    conn.sendall(hdr + payload)


def _mysql_recv(conn: socket.socket) -> tuple[int, bytes]:
    hdr = conn.recv(4)
    if len(hdr) < 4:
        return 0, b""
    l = hdr[0] | (hdr[1] << 8) | (hdr[2] << 16)
    seq = hdr[3]
    buf = bytearray()
    while len(buf) < l:
        c = conn.recv(l - len(buf))
        if not c:
            break
        buf.extend(c)
    return seq, bytes(buf)


def _mysql_send_resultset(conn: socket.socket, cols: list[str], rows: list[tuple[Any, ...]]) -> None:
    seq = 1
    _mysql_send(conn, seq, bytes([len(cols)]))
    seq += 1
    for c in cols:
        col_pkt = (
            _mysql_lenenc_str("def")
            + _mysql_lenenc_str("db")
            + _mysql_lenenc_str("tbl")
            + _mysql_lenenc_str("tbl")
            + _mysql_lenenc_str(c)
            + _mysql_lenenc_str(c)
            + b"\x0c\x21\x00\xff\x00\x00\x00\xfd\x00\x00\x00\x00"
        )
        _mysql_send(conn, seq, col_pkt)
        seq += 1
    _mysql_send(conn, seq, b"\xfe\x00\x00\x02\x00")
    seq += 1
    for row in rows:
        rp = bytearray()
        for val in row:
            rp.extend(_mysql_lenenc_str(None if val is None else str(val)))
        _mysql_send(conn, seq, bytes(rp))
        seq += 1
    _mysql_send(conn, seq, b"\xfe\x00\x00\x02\x00")


class FakeMySQLServer(_BaseFakeTCPServer):
    """Real MySQL v10 protocol test server supporting vulnerable and hardened modes."""

    def __init__(self, vulnerable: bool = True, cert_files: tuple[Path, Path] | None = None) -> None:
        super().__init__(cert_files=cert_files)
        self.vulnerable = vulnerable

    def handle_client(self, conn: socket.socket) -> None:
        ver = "8.0.35-MySQL-Community" if self.vulnerable else "8.4.3-MySQL-Hardened"
        plugin = "mysql_native_password" if self.vulnerable else "caching_sha2_password"
        caps = CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION | CLIENT_PLUGIN_AUTH
        if self.cert_files is not None:
            caps |= CLIENT_SSL
        cap_low = caps & 0xFFFF
        cap_high = (caps >> 16) & 0xFFFF
        hs = bytearray()
        hs.append(10)
        hs.extend(ver.encode("ascii") + b"\x00")
        hs.extend(struct.pack("<I", 42))
        hs.extend(b"12345678\x00")
        hs.extend(struct.pack("<H", cap_low))
        hs.append(45)
        hs.extend(struct.pack("<H", 2))
        hs.extend(struct.pack("<H", cap_high))
        hs.append(21)
        hs.extend(b"\x00" * 10)
        hs.extend(b"901234567890\x00")
        hs.extend(plugin.encode("ascii") + b"\x00")
        _mysql_send(conn, 0, bytes(hs))

        seq, pkt = _mysql_recv(conn)
        if not pkt:
            return
        client_flags = struct.unpack_from("<I", pkt, 0)[0]
        if (client_flags & CLIENT_SSL) and len(pkt) == 32 and self.cert_files is not None:
            conn = self._wrap_tls(conn)
            seq, pkt = _mysql_recv(conn)
            if not pkt:
                return

        pos = 32
        nul = pkt.find(b"\x00", pos)
        username = pkt[pos:nul].decode("utf-8", errors="replace") if nul != -1 else ""
        if self.vulnerable and username == "":
            _mysql_send(conn, seq + 1, b"\x00\x00\x00\x02\x00\x00\x00")
        elif username in ("admin", "app_svc", "root"):
            _mysql_send(conn, seq + 1, b"\x00\x00\x00\x02\x00\x00\x00")
        else:
            err = b"\xff" + struct.pack("<H", 1045) + b"#28000Access denied for user"
            _mysql_send(conn, seq + 1, err)
            return

        while True:
            _, qpkt = _mysql_recv(conn)
            if not qpkt or qpkt[0] == 0x01:
                break
            if qpkt[0] == 0x03:
                sql = qpkt[1:].decode("utf-8", errors="replace").lower()
                if "show variables" in sql:
                    rows = [
                        ("version", ver),
                        ("require_secure_transport", "OFF" if self.vulnerable else "ON"),
                        ("local_infile", "ON" if self.vulnerable else "OFF"),
                        ("secure_file_priv", "" if self.vulnerable else "/var/lib/mysql-files"),
                        ("general_log", "OFF" if self.vulnerable else "ON"),
                        ("bind_address", "0.0.0.0" if self.vulnerable else "127.0.0.1"),
                        ("default_authentication_plugin", plugin),
                    ]
                    if not self.vulnerable:
                        rows.append(("validate_password.policy", "STRONG"))
                    _mysql_send_resultset(conn, ["Variable_name", "Value"], rows)
                elif "from mysql.user" in sql:
                    if self.vulnerable:
                        rows = [
                            ("root", "%", "mysql_native_password", "N", "N", "Y", "Y", "Y", "Y"),
                            ("app_svc", "%", "mysql_native_password", "N", "N", "Y", "Y", "Y", "N"),
                        ]
                    else:
                        rows = [
                            ("root", "127.0.0.1", "caching_sha2_password", "N", "Y", "Y", "N", "N", "N"),
                            ("app_ro", "10.0.1.5", "caching_sha2_password", "N", "Y", "N", "N", "N", "N"),
                        ]
                    _mysql_send_resultset(
                        conn,
                        ["User", "Host", "plugin", "account_locked", "password_expired", "Super_priv", "File_priv", "Grant_priv", "Shutdown_priv"],
                        rows,
                    )
                elif "from information_schema.user_privileges" in sql:
                    _mysql_send_resultset(conn, ["GRANTEE", "PRIVILEGE_TYPE", "IS_GRANTABLE"], [])
                elif "from mysql.db" in sql:
                    rows = [("app_svc", "%", "billing_db", "Y")] if self.vulnerable else []
                    _mysql_send_resultset(conn, ["User", "Host", "Db", "Grant_priv"], rows)
                elif "from mysql.func" in sql:
                    rows = [("sys_exec", "lib_mysqludf_sys.so", "function")] if self.vulnerable else []
                    _mysql_send_resultset(conn, ["name", "dl", "type"], rows)
                elif "information_schema.routines" in sql:
                    rows = (
                        [("prod", "dyn_lookup", "PROCEDURE", "DEFINER", "PREPARE stmt FROM @q; EXECUTE stmt;")]
                        if self.vulnerable
                        else []
                    )
                    _mysql_send_resultset(
                        conn, ["ROUTINE_SCHEMA", "ROUTINE_NAME", "ROUTINE_TYPE", "SECURITY_TYPE", "ROUTINE_DEFINITION"], rows
                    )
                elif "information_schema.triggers" in sql:
                    _mysql_send_resultset(
                        conn, ["TRIGGER_SCHEMA", "TRIGGER_NAME", "EVENT_OBJECT_TABLE", "ACTION_STATEMENT"], []
                    )
                elif "information_schema.plugins" in sql:
                    rows = [] if self.vulnerable else [("audit_log", "ACTIVE"), ("connection_control", "ACTIVE")]
                    _mysql_send_resultset(conn, ["PLUGIN_NAME", "PLUGIN_STATUS"], rows)
                elif "from mysql.servers" in sql:
                    rows = [("erp_link", "10.20.30.40", "erp", "link_svc", "3306")] if self.vulnerable else []
                    _mysql_send_resultset(conn, ["Server_name", "Host", "Db", "Username", "Port"], rows)
                elif "information_schema.columns" in sql:
                    rows = [("prod", "users", "password_hash", "varchar")] if self.vulnerable else []
                    _mysql_send_resultset(conn, ["TABLE_SCHEMA", "TABLE_NAME", "COLUMN_NAME", "DATA_TYPE"], rows)
                else:
                    _mysql_send_resultset(conn, ["result"], [("ok",)])


def _pg_msg(msg_type: str, body: bytes) -> bytes:
    return msg_type.encode("ascii") + struct.pack("!I", 4 + len(body)) + body


def _pg_send_rows(conn: socket.socket, cols: list[str], rows: list[tuple[Any, ...]]) -> None:
    tdesc = bytearray(struct.pack("!H", len(cols)))
    for c in cols:
        tdesc.extend(c.encode("utf-8") + b"\x00")
        tdesc.extend(struct.pack("!IhIhih", 0, 0, 25, -1, -1, 0))
    conn.sendall(_pg_msg("T", bytes(tdesc)))
    for r in rows:
        d = bytearray(struct.pack("!H", len(cols)))
        for val in r:
            if val is None:
                d.extend(struct.pack("!i", -1))
            else:
                b = str(val).encode("utf-8")
                d.extend(struct.pack("!i", len(b)) + b)
        conn.sendall(_pg_msg("D", bytes(d)))
    conn.sendall(_pg_msg("C", b"SELECT\x00"))
    conn.sendall(_pg_msg("Z", b"I"))


class FakePostgresServer(_BaseFakeTCPServer):
    """Real PostgreSQL v3.0 wire protocol server supporting vulnerable and hardened states."""

    def __init__(self, vulnerable: bool = True, cert_files: tuple[Path, Path] | None = None) -> None:
        super().__init__(cert_files=cert_files)
        self.vulnerable = vulnerable

    def handle_client(self, conn: socket.socket) -> None:
        hdr = conn.recv(8)
        if len(hdr) < 8:
            return
        total_len, code = struct.unpack("!II", hdr)
        if code == PG_SSL_REQUEST_CODE:
            if self.cert_files is not None and not self.vulnerable:
                conn.sendall(b"S")
                conn = self._wrap_tls(conn)
                hdr = conn.recv(8)
                if len(hdr) < 8:
                    return
                total_len, code = struct.unpack("!II", hdr)
            else:
                conn.sendall(b"N")
                return
        # Read remaining startup body
        rem = max(0, total_len - 8)
        _ = conn.recv(rem)

        ver = "14.10" if self.vulnerable else "16.5"
        if self.vulnerable:
            conn.sendall(_pg_msg("R", struct.pack("!I", 0)))  # trust auth!
            conn.sendall(_pg_msg("S", f"server_version\x00{ver}\x00".encode("ascii")))
            conn.sendall(_pg_msg("Z", b"I"))
        else:
            conn.sendall(_pg_msg("R", struct.pack("!I", 10) + b"SCRAM-SHA-256\x00\x00"))
            return  # Pre-auth probe stops cleanly here for unauth hardened check

        while True:
            mhdr = conn.recv(5)
            if len(mhdr) < 5:
                break
            mtype = chr(mhdr[0])
            mlen = struct.unpack("!I", mhdr[1:5])[0]
            body = conn.recv(max(0, mlen - 4))
            if mtype == "X":
                break
            if mtype == "Q":
                sql = body.rstrip(b"\x00").decode("utf-8", errors="replace").lower()
                if "show server_version" in sql:
                    _pg_send_rows(conn, ["server_version"], [(ver,)])
                elif "from pg_settings" in sql:
                    _pg_send_rows(
                        conn,
                        ["name", "setting"],
                        [
                            ("server_version", ver),
                            ("ssl", "off"),
                            ("password_encryption", "md5"),
                            ("listen_addresses", "*"),
                            ("log_connections", "off"),
                            ("log_disconnections", "off"),
                            ("log_statement", "none"),
                            ("shared_preload_libraries", ""),
                        ],
                    )
                elif "from pg_roles" in sql:
                    _pg_send_rows(
                        conn,
                        ["rolname", "rolsuper", "rolcreaterole", "rolcreatedb", "rolcanlogin", "rolbypassrls", "rolvaliduntil"],
                        [
                            ("postgres", "t", "t", "t", "t", "t", ""),
                            ("app_service", "t", "f", "f", "t", "t", ""),
                            ("low_priv_user", "f", "f", "f", "t", "f", ""),
                        ],
                    )
                elif "from pg_auth_members" in sql:
                    _pg_send_rows(conn, ["role", "member"], [("dev_admin", "low_priv_user"), ("postgres", "dev_admin")])
                elif "from information_schema.role_table_grants" in sql:
                    rows = [("public", "audit_notes", "SELECT")] if self.vulnerable else []
                    _pg_send_rows(conn, ["table_schema", "table_name", "privilege_type"], rows)
                elif "from pg_extension" in sql:
                    _pg_send_rows(conn, ["extname", "extversion"], [("plperl", "1.0"), ("plpython3u", "1.0")])
                elif "from pg_proc" in sql:
                    _pg_send_rows(
                        conn,
                        ["nspname", "proname", "prosecdef", "prosrc"],
                        [("public", "elevate_helper", "t", "EXECUTE 'SELECT ' || user_input;")],
                    )
                elif "from pg_foreign_server" in sql:
                    _pg_send_rows(conn, ["srvname", "fdwname", "srvoptions"], [("warehouse_fdw", "postgres_fdw", "{host=10.50.0.12}")])
                elif "from pg_user_mappings" in sql:
                    _pg_send_rows(conn, ["umuser", "srvname", "umoptions"], [("app_service", "warehouse_fdw", "{password=fdw_secret}")])
                elif "information_schema.columns" in sql:
                    _pg_send_rows(conn, ["table_schema", "table_name", "column_name", "data_type"], [("public", "customers", "aadhaar", "text")])
                else:
                    _pg_send_rows(conn, ["ok"], [("1",)])


class FakeMSSQLServer(_BaseFakeTCPServer):
    """Real TDS Pre-Login responder."""

    def __init__(self, vulnerable: bool = True) -> None:
        super().__init__()
        self.vulnerable = vulnerable

    def handle_client(self, conn: socket.socket) -> None:
        _ = conn.recv(512)
        enc = ENCRYPT_OFF if self.vulnerable else ENCRYPT_REQ
        ver_bytes = struct.pack("!BBBBH", 15, 0, 4316 >> 8, 4316 & 0xFF, 0) if self.vulnerable else struct.pack("!BBBBH", 16, 0, 4150 >> 8, 4150 & 0xFF, 0)
        opts = [(0x00, 6), (0x01, 1), (0x02, 1)]
        off = len(opts) * 5 + 1
        table = bytearray()
        for t, l in opts:
            table.extend(struct.pack("!BHH", t, off, l))
            off += l
        table.append(0xFF)
        payload = bytes(table) + ver_bytes + bytes([enc, 0x00])
        hdr = struct.pack("!BBHHBB", TDS_REPLY, 0x01, 8 + len(payload), 0, 0, 0)
        conn.sendall(hdr + payload)


class FakeOracleTNSServer(_BaseFakeTCPServer):
    """Real Oracle TNS CONNECT responder."""

    def __init__(self, vulnerable: bool = True) -> None:
        super().__init__()
        self.vulnerable = vulnerable

    def handle_client(self, conn: socket.socket) -> None:
        data = conn.recv(2048).decode("ascii", errors="replace")
        if "COMMAND=version" in data:
            if self.vulnerable:
                body = b"TNSLSNR for Linux: Version 19.12.0.0.0 - Production VSNNUM=318767104"
                hdr = struct.pack("!HHBBH", 8 + len(body), 0, TNS_ACCEPT, 0, 0)
                conn.sendall(hdr + body)
            else:
                body = b"(ERR=1189)"
                hdr = struct.pack("!HHBBH", 8 + len(body), 0, TNS_REFUSE, 0, 0)
                conn.sendall(hdr + body)
            return
        body = b"TNS_OK"
        pkt_type = TNS_ACCEPT if self.vulnerable else TNS_REFUSE
        hdr = struct.pack("!HHBBH", 8 + len(body), 0, pkt_type, 0, 0)
        conn.sendall(hdr + body)


class FakeMongoServer(_BaseFakeTCPServer):
    """Real MongoDB OP_MSG BSON server supporting vulnerable and hardened states."""

    def __init__(self, vulnerable: bool = True) -> None:
        super().__init__()
        self.vulnerable = vulnerable

    def handle_client(self, conn: socket.socket) -> None:
        while True:
            hdr = conn.recv(16)
            if len(hdr) < 16:
                break
            msg_len, req_id, _, op_code = struct.unpack("<iiii", hdr)
            body = bytearray()
            while len(body) < msg_len - 16:
                c = conn.recv((msg_len - 16) - len(body))
                if not c:
                    break
                body.extend(c)
            if op_code != OP_MSG:
                break
            cmd, _ = bson_decode_document(bytes(body), 5)

            if "hello" in cmd or "isMaster" in cmd:
                reply = {"ok": 1, "ismaster": True, "maxWireVersion": 17, "saslSupportedMechs": ["SCRAM-SHA-256"]}
            elif "buildInfo" in cmd:
                reply = {"ok": 1, "version": "6.0.8" if self.vulnerable else "7.0.15"}
            elif "listDatabases" in cmd:
                if self.vulnerable:
                    reply = {"ok": 1, "databases": [{"name": "admin"}, {"name": "customers_pii"}]}
                else:
                    reply = {"ok": 0, "errmsg": "Command listDatabases requires authentication", "code": 13}
            elif "usersInfo" in cmd:
                reply = (
                    {"ok": 1, "users": [{"user": "admin", "db": "admin", "roles": [{"role": "root"}]}]}
                    if self.vulnerable
                    else {"ok": 0, "errmsg": "Unauthorized", "code": 13}
                )
            elif "getParameter" in cmd:
                reply = {"ok": 1, "javascriptEnabled": self.vulnerable}
            elif "getCmdLineOpts" in cmd:
                reply = {
                    "ok": 1,
                    "parsed": {
                        "net": {"bindIp": "0.0.0.0" if self.vulnerable else "127.0.0.1"},
                        "security": {"authorization": "disabled" if self.vulnerable else "enabled"},
                    },
                }
            else:
                reply = {"ok": 1}

            r_bson = bson_encode_document(reply)
            r_payload = struct.pack("<IB", 0, 0) + r_bson
            r_hdr = struct.pack("<iiii", 16 + len(r_payload), req_id + 1, req_id, OP_MSG)
            conn.sendall(r_hdr + r_payload)


class FakeRedisServer(_BaseFakeTCPServer):
    """Lightweight Redis RESP protocol test server."""

    def handle_client(self, conn: socket.socket) -> None:
        while True:
            data = conn.recv(1024).decode("utf-8", errors="replace")
            if not data:
                break
            up = data.upper()
            if "PING" in up:
                conn.sendall(b"+PONG\r\n")
            elif "INFO" in up:
                info = b"# Server\r\nredis_version:7.2.4\r\n"
                conn.sendall(f"${len(info)}\r\n".encode("ascii") + info + b"\r\n")
            elif "CONFIG" in up and "REQUIREPASS" in up:
                conn.sendall(b"*2\r\n$11\r\nrequirepass\r\n$0\r\n\r\n")
            else:
                conn.sendall(b"+OK\r\n")


class FakeElasticsearchServer(_BaseFakeTCPServer):
    """Lightweight Elasticsearch REST JSON test server."""

    def handle_client(self, conn: socket.socket) -> None:
        req = conn.recv(2048).decode("utf-8", errors="replace")
        first_line = req.splitlines()[0] if req else ""
        if "/_cat/indices" in first_line:
            body = b'[{"index":"customers_pii","health":"green","docs.count":"1200"}]'
        elif "/_cluster/health" in first_line:
            body = b'{"cluster_name":"prod-es","status":"green"}'
        else:
            body = b'{"cluster_name":"prod-es","version":{"number":"8.12.0"}}'
        resp = (
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
            + str(len(body)).encode("ascii")
            + b"\r\nConnection: close\r\n\r\n"
            + body
        )
        conn.sendall(resp)
