"""Real local HTTP vulnerable & hardened SQL/NoSQL/Tenant test web application."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse


class VulnTestWebApp:
    """Thread-safe local HTTP test app exposing SQLi, NoSQLi, tenant IDOR, and hardened endpoints."""

    def __init__(self) -> None:
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.db_lock = threading.Lock()
        self.db.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, secret_note TEXT)")
        self.db.execute("INSERT INTO items VALUES (1, 'alpha', 'public_item'), (2, 'beta', 'internal_item')")
        self.db.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT)")
        self.db.execute("INSERT INTO users VALUES (1, 'admin', 'super_secret_pw', 'admin')")
        self.db.execute("CREATE TABLE profiles (id INTEGER PRIMARY KEY, username TEXT)")
        self.db.commit()

        self.nosql_docs = [
            {"username": "admin", "password": "secret_mongo_pw", "role": "admin"},
            {"username": "alice", "password": "alice_pw", "role": "user"},
        ]
        self.remediated_sqli = False
        self.oob_tokens: set[str] = set()

        app_ref = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send(self, status: int, body: Any) -> None:
                raw = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _read_json(self) -> dict[str, Any]:
                length = int(self.headers.get("Content-Length", "0") or "0")
                if length <= 0:
                    return {}
                return json.loads(self.rfile.read(length).decode("utf-8"))

            def do_GET(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                qs = parse_qs(parsed.query)
                val = qs.get("id", ["1"])[0]

                if parsed.path == "/vuln/error":
                    if app_ref.remediated_sqli:
                        with app_ref.db_lock:
                            rows = app_ref.db.execute("SELECT id, name FROM items WHERE id = ?", (val,)).fetchall()
                        self._send(200, {"rows": rows})
                        return
                    with app_ref.db_lock:
                        try:
                            rows = app_ref.db.execute(f"SELECT id, name FROM items WHERE id = '{val}'").fetchall()
                            self._send(200, {"rows": rows})
                        except sqlite3.Error as exc:
                            self._send(500, {"error": f"SQLITE_ERROR: {exc}"})
                    return

                if parsed.path == "/vuln/boolean":
                    with app_ref.db_lock:
                        try:
                            rows = app_ref.db.execute(f"SELECT id, name FROM items WHERE id = {val}").fetchall()
                            self._send(200, {"count": len(rows), "rows": rows})
                        except sqlite3.Error:
                            self._send(200, {"count": 0, "rows": []})
                    return

                if parsed.path == "/vuln/union":
                    with app_ref.db_lock:
                        try:
                            rows = app_ref.db.execute(f"SELECT name FROM items WHERE id = '{val}'").fetchall()
                            self._send(200, {"rows": rows})
                        except sqlite3.Error as exc:
                            self._send(500, {"error": str(exc)})
                    return

                if parsed.path == "/vuln/time":
                    if "randomblob" in val.lower() or "sleep" in val.lower():
                        time.sleep(1.55)
                    self._send(200, {"ok": True})
                    return

                if parsed.path == "/vuln/profile":
                    uname = qs.get("username", [""])[0]
                    with app_ref.db_lock:
                        try:
                            rows = app_ref.db.execute("SELECT username FROM profiles WHERE username = ?", (uname,)).fetchall()
                            if rows:
                                stored_u = rows[0][0]
                                # Unsafe second-order query reuse!
                                app_ref.db.execute(f"SELECT id FROM users WHERE username = '{stored_u}'").fetchall()
                            self._send(200, {"ok": True})
                        except sqlite3.Error as exc:
                            self._send(500, {"error": f"sqlite_error second-order: {exc}"})
                    return

                if parsed.path == "/api/tenants/records":
                    # Broken horizontal isolation: returns tenant-a sensitive data even when X-Tenant-ID is tenant-b
                    self._send(200, {"tenant": "tenant-a", "record": "cross_tenant_secret_data"})
                    return

                if parsed.path == "/vuln/header":
                    ua = self.headers.get("User-Agent", "")
                    if "'" in ua:
                        self._send(500, {"error": "SQLITE_ERROR near User-Agent syntax error"})
                        return
                    self._send(200, {"ok": True})
                    return

                if parsed.path == "/oob-trigger":
                    if "tirdb_" in val:
                        import re

                        m = re.search(r"tirdb_([0-9a-f]+)", val)
                        if m:
                            app_ref.oob_tokens.add(m.group(1))
                    self._send(200, {"ok": True})
                    return

                if parsed.path.startswith("/verify/"):
                    tok = parsed.path.split("/verify/", 1)[1]
                    if tok in app_ref.oob_tokens:
                        self._send(200, {"verified": True, "token": tok})
                    else:
                        self._send(404, {"verified": False})
                    return

                if parsed.path == "/nosql/search":
                    # Support GET query-string bracket operator (?username[$ne]=...)
                    if "username[$ne]" in qs:
                        ne_val = qs["username[$ne]"][0]
                        matched = [d["username"] for d in app_ref.nosql_docs if d["username"] != ne_val]
                        self._send(200, {"results": matched})
                        return
                    uname_q = qs.get("username", [""])[0]
                    matched = [d["username"] for d in app_ref.nosql_docs if d["username"] == uname_q]
                    self._send(200, {"results": matched})
                    return

                if parsed.path in ("/safe/item", "/safe/tenants/records"):
                    if parsed.path == "/safe/tenants/records" and self.headers.get("X-Tenant-ID") != "tenant-a":
                        self._send(403, {"error": "Forbidden"})
                        return
                    with app_ref.db_lock:
                        rows = app_ref.db.execute("SELECT id, name FROM items WHERE id = ?", (val,)).fetchall()
                    self._send(200, {"rows": rows})
                    return

                self._send(404, {"error": "not found"})

            def do_POST(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                body = self._read_json()

                if parsed.path == "/vuln/login":
                    u = str(body.get("username", ""))
                    p = str(body.get("password", ""))
                    with app_ref.db_lock:
                        try:
                            row = app_ref.db.execute(
                                f"SELECT username, role FROM users WHERE username = '{u}' AND password = '{p}'"
                            ).fetchone()
                            if row:
                                self._send(200, {"authenticated": True, "username": row[0]})
                            else:
                                self._send(401, {"error": "invalid credentials"})
                        except sqlite3.Error as exc:
                            self._send(500, {"error": str(exc)})
                    return

                if parsed.path == "/vuln/profile":
                    uname = str(body.get("username", ""))
                    with app_ref.db_lock:
                        app_ref.db.execute("INSERT INTO profiles (username) VALUES (?)", (uname,))
                        app_ref.db.commit()
                    self._send(201, {"stored": True})
                    return

                if parsed.path == "/nosql/login":
                    u = body.get("username")
                    p = body.get("password")
                    matched = [
                        d for d in app_ref.nosql_docs
                        if _mongo_match(d["username"], u) and _mongo_match(d["password"], p)
                    ]
                    if matched:
                        self._send(200, {"authenticated": True, "user": matched[0]["username"]})
                    else:
                        self._send(401, {"error": "invalid login"})
                    return

                if parsed.path == "/nosql/search":
                    q = body.get("query") or body.get("username")
                    flt = body.get("filter")
                    if isinstance(flt, dict) and "$where" in flt:
                        expr = str(flt["$where"])
                        if "1==1" in expr:
                            self._send(200, {"results": [d["username"] for d in app_ref.nosql_docs]})
                            return
                        self._send(200, {"results": []})
                        return
                    matched = [d["username"] for d in app_ref.nosql_docs if _mongo_match(d["username"], q)]
                    self._send(200, {"results": matched})
                    return

                if parsed.path in ("/safe/nosql/login", "/safe/nosql/search"):
                    # Strict type checking blocks MongoDB operator dictionaries!
                    if any(isinstance(v, dict) for v in body.values()):
                        self._send(400, {"error": "invalid input type"})
                        return
                    self._send(401 if "login" in parsed.path else 200, {"error": "invalid" if "login" in parsed.path else "none", "results": []})
                    return

                self._send(404, {"error": "not found"})

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def start(self) -> str:
        self._thread.start()
        return self.base_url

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


def _mongo_match(doc_val: str, expr: Any) -> bool:
    if isinstance(expr, dict):
        if "$ne" in expr:
            return doc_val != str(expr["$ne"])
        if "$gt" in expr:
            return doc_val > str(expr["$gt"])
        if "$regex" in expr:
            import re

            return bool(re.search(str(expr["$regex"]), doc_val))
        if "$exists" in expr:
            return bool(expr["$exists"])
        return False
    return doc_val == str(expr)
