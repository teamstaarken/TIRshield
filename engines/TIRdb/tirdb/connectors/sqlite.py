"""Engine-specific SQLite security connector (file permissions, plaintext header, schema, triggers, extensions)."""

from __future__ import annotations

import hashlib
import os
import platform
import sqlite3
import stat
import struct
import subprocess
from pathlib import Path
from typing import Any

from ..core.safety import PayloadSafetyValidator
from .base import (
    AuthProbeResult,
    DatabaseConnector,
    DatabaseSnapshot,
    ProtocolValidationEngine,
    ProtocolValidationProfile,
    QueryResult,
    TLSInspectionResult,
)

_SENSITIVE_COL_TOKENS = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "api_key",
    "ssn",
    "aadhaar",
    "pan",
    "card_number",
    "cvv",
)


class SQLiteProtocolEngine(ProtocolValidationEngine):
    """Dedicated SQLite3 file format and pragma validation engine."""

    def __init__(self, connector: "SQLiteConnector") -> None:
        self.connector = connector

    def inspect_protocol(self) -> ProtocolValidationProfile:
        p = self.connector._db_path()
        header = p.read_bytes()[:100] if p.exists() else b""
        is_plain = header[:16] == b"SQLite format 3\x00"
        page_size = struct.unpack(">H", header[16:18])[0] if len(header) >= 18 else 0
        if page_size == 1:
            page_size = 65536
        insecure: list[str] = []
        if is_plain:
            insecure.append("Unencrypted SQLite format 3 header")
        fp_seed = f"sqlite|{is_plain}|{page_size}"
        return ProtocolValidationProfile(
            engine="sqlite",
            protocol_version="SQLite Format 3" if is_plain else "Opaque/Encrypted SQLite",
            build_edition="SQLite Embedded",
            server_capabilities=[f"page_size={page_size}"],
            advertised_auth_mechanisms=["OS File ACL"],
            insecure_protocol_flags=insecure,
            connection_behavior="Local File URI mode=ro",
            response_fingerprint=hashlib.sha256(fp_seed.encode("utf-8")).hexdigest()[:16],
        )


class SQLiteConnector(DatabaseConnector):
    """Dedicated connector for SQLite database files (permissions, encryption, triggers, schema exposure)."""

    engine_name = "sqlite"
    default_port = 0

    def _db_path(self) -> Path:
        raw = self.target.sqlite_path or self.target.database_name or self.target.host
        return Path(raw)

    def validate_connection(self) -> tuple[bool, str]:
        self._guard_request()
        p = self._db_path()
        if not p.exists() or not p.is_file():
            return False, f"SQLite database file not found: {p}"
        try:
            with sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=self.safety_options.connect_timeout_sec) as conn:
                ver = conn.execute("SELECT sqlite_version()").fetchone()[0]
            return True, f"SQLite {ver} opened safely in read-only mode ({p})"
        except sqlite3.DatabaseError as exc:
            return False, f"SQLite file could not be opened as plaintext SQLite3 (may be encrypted or invalid): {exc}"

    def identify_engine_and_version(self) -> tuple[str, str, str]:
        self._guard_request()
        p = self._db_path()
        if p.exists():
            try:
                with sqlite3.connect(f"file:{p}?mode=ro", uri=True) as conn:
                    ver = str(conn.execute("SELECT sqlite_version()").fetchone()[0])
                return "sqlite", ver, f"SQLite {ver} ({p.name})"
            except sqlite3.DatabaseError:
                return "sqlite", sqlite3.sqlite_version, f"SQLite encrypted/opaque ({p.name})"
        return "sqlite", sqlite3.sqlite_version, "SQLite"

    def identify_authentication_methods(self) -> AuthProbeResult:
        self._guard_request()
        p = self._db_path()
        res = AuthProbeResult(
            authentication_required=False,
            anonymous_allowed=True,
            mechanisms=["OS File Permissions (No native SQLite user authentication)"],
            weak_mechanisms=["No built-in multi-user database authentication"],
        )
        if p.exists():
            header = p.read_bytes()[:16]
            if header == b"SQLite format 3\x00":
                res.weak_mechanisms.append("Plaintext SQLite format 3 header (no SQLCipher/SEE encryption)")
            else:
                res.authentication_required = True
                res.anonymous_allowed = False
                res.mechanisms = ["Encrypted SQLite page format (SQLCipher/SEE suspected)"]
                res.weak_mechanisms = []
        return res

    def inspect_tls(self) -> TLSInspectionResult:
        return TLSInspectionResult(
            supported=False,
            error="SQLite is an embedded file database; transport TLS does not apply unless exposed over a network wrapper.",
        )

    def attempt_login(self, username: str, password: str) -> tuple[bool, str]:
        return False, "SQLite does not support native network user authentication."

    def execute_safe_query(self, query: str, params: tuple[Any, ...] | None = None) -> QueryResult:
        self._guard_request()
        allowed, reason = PayloadSafetyValidator.validate_payload(
            query, read_only=self.safety_options.read_only
        )
        if not allowed:
            return QueryResult(error=reason)
        p = self._db_path()
        if not p.exists():
            return QueryResult(error=f"SQLite path does not exist: {p}")
        try:
            with sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=self.safety_options.query_timeout_sec) as conn:
                cur = conn.execute(query, params or ())
                cols = [d[0] for d in cur.description] if cur.description else []
                rows = [tuple(r) for r in cur.fetchmany(200)] if cols else []
                return QueryResult(columns=cols, rows=rows, row_count=len(rows))
        except Exception as exc:
            return QueryResult(error=str(exc))

    def enumerate_permissions(self) -> dict[str, Any]:
        self._guard_request()
        p = self._db_path()
        perms: dict[str, Any] = {"file_path": str(p), "world_readable": False, "world_writable": False, "acl_notes": ""}
        if not p.exists():
            return {"users": [], "privileges": [], "file_permissions": perms, "error": "File not found"}

        st = os.stat(p)
        mode = st.st_mode
        perms["octal_mode"] = oct(stat.S_IMODE(mode))
        if platform.system() != "Windows":
            perms["world_readable"] = bool(mode & stat.S_IROTH)
            perms["world_writable"] = bool(mode & stat.S_IWOTH)
        else:
            try:
                proc = subprocess.run(
                    ["icacls", str(p)],
                    capture_output=True,
                    text=True,
                    timeout=3,
                    check=False,
                )
                out = proc.stdout or ""
                perms["acl_notes"] = out.strip()
                low = out.lower()
                if "everyone:(" in low or "builtin\\users:(f)" in low or "authenticated users:(f)" in low:
                    perms["world_readable"] = True
                if "everyone:(f)" in low or "everyone:(m)" in low or "everyone:(w)" in low or "builtin\\users:(f)" in low:
                    perms["world_writable"] = True
            except Exception:
                pass
        return {"users": [], "privileges": [perms], "file_permissions": perms, "error": ""}

    def collect_configuration(self) -> DatabaseSnapshot:
        p = self._db_path()
        snap = DatabaseSnapshot(
            engine=self.engine_name,
            host=self.target.host or "localhost",
            port=0,
            database_name=str(p),
        )
        _, ver, banner = self.identify_engine_and_version()
        snap.version = ver
        snap.banner = banner
        snap.auth_info = self.identify_authentication_methods()
        snap.protocol_profile = SQLiteProtocolEngine(self).inspect_protocol()
        snap.build_edition = snap.protocol_profile.build_edition
        perm_info = self.enumerate_permissions()
        snap.privileges = perm_info.get("privileges", [])
        fp = perm_info.get("file_permissions", {})
        snap.configuration["file_permissions"] = fp

        if p.exists():
            header = p.read_bytes()[:16]
            is_plaintext = header == b"SQLite format 3\x00"
            snap.configuration["plaintext_header"] = is_plaintext
            snap.encryption_settings = {
                "at_rest_encrypted": not is_plaintext,
                "tls_applicable": False,
            }
            if is_plaintext:
                # Inspect triggers, views, compile options, and sensitive columns safely in read-only mode
                try:
                    with sqlite3.connect(f"file:{p}?mode=ro", uri=True) as conn:
                        opts = [r[0] for r in conn.execute("PRAGMA compile_options").fetchall()]
                        snap.configuration["compile_options"] = opts
                        snap.configuration["secure_delete"] = conn.execute("PRAGMA secure_delete").fetchone()[0]
                        snap.configuration["journal_mode"] = conn.execute("PRAGMA journal_mode").fetchone()[0]

                        triggers = conn.execute(
                            "SELECT name, tbl_name, sql FROM sqlite_master WHERE type='trigger'"
                        ).fetchall()
                        for tname, tbl, tsql in triggers:
                            snap.procedures_and_extensions.append(
                                {"kind": "trigger", "name": str(tname), "table": str(tbl), "sql": str(tsql or "")}
                            )

                        tables = [
                            r[0]
                            for r in conn.execute(
                                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                            ).fetchall()
                        ]
                        for tbl in tables[:100]:
                            safe_tbl = str(tbl).replace('"', '""')
                            cols = conn.execute(f'PRAGMA table_info("{safe_tbl}")').fetchall()
                            for col in cols:
                                col_name = str(col[1])
                                col_type = str(col[2])
                                if any(tok in col_name.lower() for tok in _SENSITIVE_COL_TOKENS):
                                    snap.sensitive_columns.append(
                                        {"schema": "main", "table": str(tbl), "column": col_name, "type": col_type}
                                    )
                except Exception as exc:
                    snap.warnings.append(f"SQLite metadata query error: {exc}")

        snap.audit_settings = {"native_audit_logging": False, "note": "SQLite lacks built-in server audit logging."}
        return snap

    def close(self) -> None:
        self._connected = False
