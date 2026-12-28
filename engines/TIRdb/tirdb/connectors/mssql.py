"""Engine-specific Microsoft SQL Server (MSSQL) security connector."""

from __future__ import annotations

import hashlib
import time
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
from .config_parsers import parse_ini_style_config
from .wire.mssql_wire import ENCRYPT_OFF, ENCRYPT_REQ, MSSQLWireClient

try:
    import pyodbc  # type: ignore[import-not-found]
except ImportError:
    pyodbc = None


class MSSQLProtocolEngine(ProtocolValidationEngine):
    """Dedicated Microsoft SQL Server TDS 7.x protocol validation engine."""

    def __init__(self, connector: "MSSQLConnector") -> None:
        self.connector = connector

    def inspect_protocol(self) -> ProtocolValidationProfile:
        t0 = time.monotonic()
        pre = self.connector._wire().prelogin()
        rtt_ms = round((time.monotonic() - t0) * 1000.0, 2)
        caps = [f"Encryption={pre.encryption_label}", f"MARS={pre.mars_enabled}"]
        insecure: list[str] = []
        if pre.encryption_flag == ENCRYPT_OFF:
            insecure.append("TDS Pre-Login ENCRYPT_OFF permits cleartext/downgraded login")
        fp_seed = f"mssql|{pre.version}|{pre.encryption_flag}|{pre.mars_enabled}"
        return ProtocolValidationProfile(
            engine="mssql",
            protocol_version=f"TDS Pre-Login ({pre.version})",
            build_edition="SQL Server",
            handshake_rtt_ms=rtt_ms,
            server_capabilities=caps,
            advertised_auth_mechanisms=["SQL Authentication", "Windows Authentication"],
            insecure_protocol_flags=insecure,
            connection_behavior="TDS Pre-Login (0x12) -> Login7",
            response_fingerprint=hashlib.sha256(fp_seed.encode("utf-8")).hexdigest()[:16],
        )


class MSSQLConnector(DatabaseConnector):
    """Dedicated connector for Microsoft SQL Server (SQL Auth, Windows Auth, procedures, linked servers)."""

    engine_name = "mssql"
    default_port = 1433

    def _port(self) -> int:
        return int(self.target.port or self.default_port)

    def _wire(self) -> MSSQLWireClient:
        return MSSQLWireClient(
            host=self.target.host,
            port=self._port(),
            timeout=self.safety_options.connect_timeout_sec,
        )

    def validate_connection(self) -> tuple[bool, str]:
        self._guard_request()
        if self.target.host == "config-only" and self.target.config_files:
            return True, "White-box MSSQL configuration target"
        try:
            info = self._wire().prelogin()
            return True, f"Connected to MSSQL TDS {info.version} on port {self._port()}"
        except Exception as exc:
            return False, str(exc)

    def identify_engine_and_version(self) -> tuple[str, str, str]:
        self._guard_request()
        try:
            info = self._wire().prelogin()
            return "mssql", info.version or "Unknown", info.banner
        except Exception:
            return "mssql", "Unknown", ""

    def identify_authentication_methods(self) -> AuthProbeResult:
        self._guard_request()
        res = AuthProbeResult(mechanisms=["SQL Authentication", "Windows Authentication (NTLM/Kerberos)"])
        try:
            info = self._wire().prelogin()
            if info.encryption_flag == ENCRYPT_OFF:
                res.weak_mechanisms.append("Unencrypted TDS authentication permitted (ENCRYPT_OFF)")
        except Exception as exc:
            res.error = str(exc)
        return res

    def inspect_tls(self) -> TLSInspectionResult:
        self._guard_request()
        return self._wire().probe_tls()

    def _open_pyodbc(self, username: str, password: str) -> Any:
        if pyodbc is None:
            return None
        db = self.target.database_name or "master"
        timeout = int(max(1, self.safety_options.connect_timeout_sec))
        if self.credentials.get("windows_auth"):
            conn_str = (
                f"DRIVER={{ODBC Driver 18 for SQL Server}};SERVER={self.target.host},{self._port()};"
                f"DATABASE={db};Trusted_Connection=yes;TrustServerCertificate=yes;"
            )
        else:
            conn_str = (
                f"DRIVER={{ODBC Driver 18 for SQL Server}};SERVER={self.target.host},{self._port()};"
                f"DATABASE={db};UID={username};PWD={password};TrustServerCertificate=yes;"
            )
        return pyodbc.connect(conn_str, timeout=timeout)

    def attempt_login(self, username: str, password: str) -> tuple[bool, str]:
        self._guard_request()
        if pyodbc is None:
            return False, "pyodbc driver not installed for active MSSQL SQL/Windows login; TDS pre-login verified."
        try:
            conn = self._open_pyodbc(username, password)
            conn.close()
            return True, "Authenticated via ODBC"
        except Exception as exc:
            return False, str(exc)

    def execute_safe_query(self, query: str, params: tuple[Any, ...] | None = None) -> QueryResult:
        self._guard_request()
        allowed, reason = PayloadSafetyValidator.validate_payload(
            query, read_only=self.safety_options.read_only
        )
        if not allowed:
            return QueryResult(error=reason)
        if pyodbc is None:
            return QueryResult(error="pyodbc driver not installed; active SQLBatch execution unavailable.")
        try:
            conn = self._open_pyodbc(
                str(self.credentials.get("username") or self.target.username or ""),
                str(self.credentials.get("password") or ""),
            )
            try:
                cur = conn.cursor()
                cur.execute(query, params or ())
                cols = [d[0] for d in cur.description] if cur.description else []
                rows = [tuple(r) for r in cur.fetchmany(200)] if cols else []
                return QueryResult(columns=cols, rows=rows, row_count=len(rows))
            finally:
                conn.close()
        except Exception as exc:
            return QueryResult(error=str(exc))

    def enumerate_permissions(self) -> dict[str, Any]:
        self._guard_request()
        users: list[dict[str, Any]] = []
        privileges: list[dict[str, Any]] = []
        res = self.execute_safe_query(
            "SELECT sp.name, sp.type_desc, sp.is_disabled, "
            "IS_SRVROLEMEMBER('sysadmin', sp.name) AS is_sysadmin, "
            "COALESCE(sl.is_policy_checked, 0), COALESCE(sl.is_expiration_checked, 0) "
            "FROM sys.server_principals sp LEFT JOIN sys.sql_logins sl ON sp.principal_id=sl.principal_id "
            "WHERE sp.type IN ('S','U','G')"
        )
        if not res.error:
            for row in res.rows:
                name, tdesc, disabled, is_sa = row[:4]
                pol_chk = bool(row[4]) if len(row) > 4 else False
                exp_chk = bool(row[5]) if len(row) > 5 else False
                users.append(
                    {
                        "username": str(name),
                        "auth_mechanism": str(tdesc),
                        "account_locked": bool(disabled),
                        "is_superuser": bool(is_sa),
                        "policy_checked": pol_chk,
                        "password_expired": not exp_chk,
                    }
                )
        pub_res = self.execute_safe_query(
            "SELECT permission_name, state_desc FROM sys.server_permissions WHERE grantee_principal_id = 2"
        )
        for perm_name, state_desc in pub_res.rows:
            privileges.append(
                {"type": "public_grant", "grantee": "public", "privilege": f"{state_desc} {perm_name}"}
            )
        return {"users": users, "privileges": privileges, "error": res.error}

    def collect_configuration(self) -> DatabaseSnapshot:
        snap = DatabaseSnapshot(
            engine=self.engine_name,
            host=self.target.host,
            port=self._port(),
            database_name=self.target.database_name or "master",
        )
        for cfg_path_str in self.target.config_files:
            parsed = parse_ini_style_config(Path(cfg_path_str))
            if parsed:
                snap.parsed_config_files[cfg_path_str] = parsed
                snap.configuration.update(parsed)

        if self.target.host and self.target.host != "config-only":
            try:
                pre = self._wire().prelogin()
                snap.version = pre.version or "Unknown"
                snap.banner = pre.banner
                snap.instance_name = pre.instance_name
                snap.auth_info = self.identify_authentication_methods()
                snap.tls_info = self.inspect_tls()
                snap.configuration["tds_encryption"] = pre.encryption_label
                snap.configuration["force_encryption"] = 1 if pre.encryption_flag == ENCRYPT_REQ else 0
                browser = self._wire().query_sql_browser()
                if browser:
                    snap.configuration["sql_browser_instances"] = browser
                snap.protocol_profile = MSSQLProtocolEngine(self).inspect_protocol()
                snap.build_edition = snap.protocol_profile.build_edition
            except Exception as exc:
                snap.warnings.append(f"TDS pre-login probe failed: {exc}")

            if self.credentials.get("username") or self.credentials.get("windows_auth"):
                if pyodbc is not None:
                    perms = self.enumerate_permissions()
                    snap.users = perms["users"]
                    snap.privileges = perms["privileges"]
                    cfg_res = self.execute_safe_query(
                        "SELECT name, CAST(value_in_use AS INT) FROM sys.configurations "
                        "WHERE name IN ('xp_cmdshell','Ole Automation Procedures','clr enabled',"
                        "'Ad Hoc Distributed Queries','cross db ownership chaining','remote admin connections')"
                    )
                    for name, val in cfg_res.rows:
                        snap.configuration[str(name)] = int(val or 0)
                        if int(val or 0) == 1:
                            snap.procedures_and_extensions.append(
                                {"kind": "mssql_config_surface", "name": str(name), "enabled": True}
                            )
                    proc_res = self.execute_safe_query(
                        "SELECT OBJECT_NAME(m.object_id), o.type_desc, m.definition "
                        "FROM sys.sql_modules m JOIN sys.objects o ON m.object_id=o.object_id "
                        "WHERE o.is_ms_shipped = 0"
                    )
                    for pname, otype, pdef in proc_res.rows:
                        snap.procedures_and_extensions.append(
                            {
                                "kind": "trigger" if "TRIGGER" in str(otype).upper() else "routine",
                                "name": str(pname),
                                "type": str(otype),
                                "sql": str(pdef or ""),
                            }
                        )
                    tde_res = self.execute_safe_query(
                        "SELECT DB_NAME(database_id), encryption_state FROM sys.dm_database_encryption_keys"
                    )
                    snap.configuration["tde_databases"] = [
                        {"db": str(d), "state": int(st or 0)} for d, st in tde_res.rows
                    ]
                    lnk_res = self.execute_safe_query(
                        "SELECT s.name, s.product, s.data_source, ll.remote_name "
                        "FROM sys.servers s LEFT JOIN sys.linked_logins ll ON s.server_id=ll.server_id "
                        "WHERE s.is_linked = 1"
                    )
                    for sname, prod, ds, rname in lnk_res.rows:
                        snap.linked_systems.append(
                            {
                                "type": "mssql_linked_server",
                                "name": str(sname),
                                "product": str(prod or ""),
                                "data_source": str(ds or ""),
                                "remote_login": str(rname or ""),
                            }
                        )
                    aud_res = self.execute_safe_query(
                        "SELECT name, is_state_enabled FROM sys.server_audits"
                    )
                    snap.audit_settings["server_audits"] = [
                        {"name": str(n), "enabled": bool(en)} for n, en in aud_res.rows
                    ]
                else:
                    snap.warnings.append("pyodbc not installed; MSSQL deep SQL queries skipped (TDS + config evaluated).")

        snap.encryption_settings = {
            "tls_supported": snap.tls_info.supported,
            "tls_required": snap.tls_info.required,
            "force_encryption": snap.configuration.get("force_encryption", 0),
        }
        return snap

    def close(self) -> None:
        self._connected = False
