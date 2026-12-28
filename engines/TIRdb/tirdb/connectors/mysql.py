"""Engine-specific MySQL and MariaDB security connectors."""

from __future__ import annotations

from pathlib import Path
from typing import Any
import hashlib
import time

from ..core.safety import PayloadSafetyValidator
from .base import (
    AuthProbeResult,
    DatabaseConnector,
    DatabaseSnapshot,
    ProtocolValidationEngine,
    ProtocolValidationProfile,
    QueryResult,
    TLSInspectionResult,
    enumerate_weak_tls_support,
)
from .config_parsers import parse_ini_style_config
from .wire.mysql_wire import MySQLWireClient

try:
    import pymysql  # type: ignore[import-not-found]
except ImportError:
    pymysql = None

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


class MySQLProtocolEngine(ProtocolValidationEngine):
    """Dedicated MySQL/MariaDB v10 protocol validation engine."""

    def __init__(self, connector: "MySQLConnector") -> None:
        self.connector = connector

    def inspect_protocol(self) -> ProtocolValidationProfile:
        t0 = time.monotonic()
        client = self.connector._client()
        hs = client.connect_handshake()
        rtt_ms = round((time.monotonic() - t0) * 1000.0, 2)
        client.close()

        caps: list[str] = []
        cap_bits = {
            0x00000001: "CLIENT_LONG_PASSWORD",
            0x00000008: "CLIENT_CONNECT_WITH_DB",
            0x00000020: "CLIENT_COMPRESS",
            0x00000080: "CLIENT_LOCAL_FILES",
            0x00000200: "CLIENT_PROTOCOL_41",
            0x00000800: "CLIENT_SSL",
            0x00008000: "CLIENT_SECURE_CONNECTION",
            0x00010000: "CLIENT_MULTI_STATEMENTS",
            0x00080000: "CLIENT_PLUGIN_AUTH",
        }
        for bit, name in cap_bits.items():
            if hs.capabilities & bit:
                caps.append(name)

        insecure: list[str] = []
        if not hs.supports_ssl:
            insecure.append("CLIENT_SSL not advertised")
        if hs.capabilities & 0x00000080:
            insecure.append("CLIENT_LOCAL_FILES capability enabled")
        if hs.auth_plugin in ("mysql_native_password", "mysql_old_password", "mysql_clear_password"):
            insecure.append(f"Weak default auth plugin: {hs.auth_plugin}")

        sv_low = hs.server_version.lower()
        edition = "MariaDB" if hs.is_mariadb else ("Enterprise" if "enterprise" in sv_low else ("Aurora/RDS" if "aurora" in sv_low else "Community"))

        # Single non-intrusive invalid-login failure analysis
        fail_info: dict[str, Any] = {}
        try:
            ok, msg = self.connector.attempt_login("tirdb_probe_nonexistent", "invalid_probe_pw")
            fail_info = {"probe_accepted": ok, "error_reply": msg[:180], "rejects_unknown_user": not ok}
        except Exception as exc:
            fail_info = {"error": str(exc)}

        fp_seed = f"mysql|{hs.protocol_version}|{hs.is_mariadb}|{hs.auth_plugin}|{sorted(caps)}"
        return ProtocolValidationProfile(
            engine="mariadb" if hs.is_mariadb else "mysql",
            protocol_version=f"MySQL Handshake v{hs.protocol_version}",
            build_edition=edition,
            handshake_rtt_ms=rtt_ms,
            server_capabilities=caps,
            advertised_auth_mechanisms=[hs.auth_plugin] if hs.auth_plugin else [],
            auth_failure_analysis=fail_info,
            protocol_error_analysis={"greeting_conn_id": hs.connection_id},
            insecure_protocol_flags=insecure,
            connection_behavior="TCP Greeting -> Auth Response",
            response_fingerprint=hashlib.sha256(fp_seed.encode("utf-8")).hexdigest()[:16],
        )


class MySQLConnector(DatabaseConnector):
    """Dedicated connector for MySQL security architecture."""

    engine_name = "mysql"
    default_port = 3306

    def _port(self) -> int:
        return int(self.target.port or self.default_port)

    def _client(self) -> MySQLWireClient:
        return MySQLWireClient(
            host=self.target.host,
            port=self._port(),
            timeout=self.safety_options.connect_timeout_sec,
        )

    def validate_connection(self) -> tuple[bool, str]:
        self._guard_request()
        if self.target.host == "config-only" and self.target.config_files:
            return True, "White-box configuration target"
        try:
            client = self._client()
            hs = client.connect_handshake()
            client.close()
            return True, f"Connected to {hs.server_version} on port {self._port()}"
        except Exception as exc:
            return False, str(exc)

    def identify_engine_and_version(self) -> tuple[str, str, str]:
        self._guard_request()
        try:
            client = self._client()
            hs = client.connect_handshake()
            client.close()
            engine = "mariadb" if hs.is_mariadb else "mysql"
            version = hs.server_version.split("-")[0]
            return engine, version, hs.server_version
        except Exception:
            return self.engine_name, "Unknown", ""

    def identify_authentication_methods(self) -> AuthProbeResult:
        self._guard_request()
        res = AuthProbeResult()
        try:
            client = self._client()
            hs = client.connect_handshake()
            client.close()
            if hs.auth_plugin:
                res.mechanisms.append(hs.auth_plugin)
                if hs.auth_plugin in ("mysql_old_password", "mysql_native_password", "mysql_clear_password"):
                    res.weak_mechanisms.append(hs.auth_plugin)

            # Check unauthenticated / anonymous access without brute force
            anon_client = self._client()
            ok, msg = anon_client.authenticate("", "", use_tls=self.target.use_tls)
            anon_client.close()
            if ok:
                res.anonymous_allowed = True
                res.authentication_required = False
                res.authenticated = True
                res.authenticated_user = "<anonymous>"
            else:
                res.authentication_required = True
                if "access denied" not in msg.lower():
                    res.error = msg
        except Exception as exc:
            res.error = str(exc)
        return res

    def inspect_tls(self) -> TLSInspectionResult:
        self._guard_request()
        try:
            res = self._client().probe_tls()
            if res.supported:
                import socket
                import struct
                from .wire.mysql_wire import (
                    CLIENT_LONG_FLAG,
                    CLIENT_LONG_PASSWORD,
                    CLIENT_PROTOCOL_41,
                    CLIENT_SECURE_CONNECTION,
                    CLIENT_SSL,
                    _read_packet,
                    _write_packet,
                )

                def _open_mysql_tls_sock() -> socket.socket | None:
                    s = socket.create_connection(
                        (self.target.host, self._port()), timeout=self.safety_options.connect_timeout_sec
                    )
                    _read_packet(s)
                    flags = (
                        CLIENT_LONG_PASSWORD
                        | CLIENT_LONG_FLAG
                        | CLIENT_PROTOCOL_41
                        | CLIENT_SSL
                        | CLIENT_SECURE_CONNECTION
                    )
                    _write_packet(s, 1, struct.pack("<II B 23s", flags, 16777216, 45, b"\x00" * 23))
                    return s

                enumerate_weak_tls_support(
                    _open_mysql_tls_sock,
                    self.target.host,
                    res,
                    timeout=min(self.safety_options.connect_timeout_sec, 1.5),
                )
            return res
        except Exception as exc:
            return TLSInspectionResult(supported=False, error=str(exc))

    def attempt_login(self, username: str, password: str) -> tuple[bool, str]:
        self._guard_request()
        client = self._client()
        try:
            ok, msg = client.authenticate(
                username=username,
                password=password,
                database=self.target.database_name,
                use_tls=self.target.use_tls,
            )
            if ok:
                return ok, msg
            if pymysql is not None and "unsupported plugin" in msg.lower():
                conn = pymysql.connect(
                    host=self.target.host,
                    port=self._port(),
                    user=username,
                    password=password,
                    database=self.target.database_name or None,
                    connect_timeout=int(max(1, self.safety_options.connect_timeout_sec)),
                )
                conn.close()
                return True, "Authenticated via pymysql"
            return ok, msg
        except Exception as exc:
            return False, str(exc)
        finally:
            client.close()

    def _open_authenticated(self) -> tuple[MySQLWireClient | None, str]:
        username = str(self.credentials.get("username") or self.target.username or "")
        password = str(self.credentials.get("password") or "")
        client = self._client()
        ok, msg = client.authenticate(
            username=username,
            password=password,
            database=self.target.database_name,
            use_tls=self.target.use_tls,
        )
        if not ok:
            client.close()
            return None, msg
        return client, ""

    def execute_safe_query(self, query: str, params: tuple[Any, ...] | None = None) -> QueryResult:
        self._guard_request()
        allowed, reason = PayloadSafetyValidator.validate_payload(
            query, read_only=self.safety_options.read_only
        )
        if not allowed:
            return QueryResult(error=reason)
        if params:
            return QueryResult(error="Parameterized inline binding not used on raw COM_QUERY; pass validated static query.")
        try:
            client, err = self._open_authenticated()
            if client is None:
                return QueryResult(error=err)
            try:
                cols, rows, qerr = client.query(query, max_rows=200)
                return QueryResult(columns=cols, rows=rows, row_count=len(rows), error=qerr)
            finally:
                client.close()
        except Exception as exc:
            return QueryResult(error=str(exc))

    def enumerate_permissions(self) -> dict[str, Any]:
        self._guard_request()
        users: list[dict[str, Any]] = []
        privileges: list[dict[str, Any]] = []
        client, err = self._open_authenticated()
        if client is None:
            return {"users": users, "privileges": privileges, "error": err}
        try:
            _, user_rows, u_err = client.query(
                "SELECT User, Host, plugin, account_locked, password_expired "
                "FROM mysql.user LIMIT 200"
            )
            if not u_err:
                for u, h, plugin, locked, expired in user_rows:
                    users.append(
                        {
                            "username": str(u or ""),
                            "host": str(h or ""),
                            "auth_mechanism": str(plugin or ""),
                            "account_locked": str(locked or "N").upper() == "Y",
                            "password_expired": str(expired or "N").upper() == "Y",
                            "is_superuser": False,
                        }
                    )
            _, priv_rows, _ = client.query(
                "SELECT GRANTEE, PRIVILEGE_TYPE, IS_GRANTABLE FROM information_schema.USER_PRIVILEGES LIMIT 500"
            )
            for grantee, priv_type, is_grantable in priv_rows:
                privileges.append(
                    {
                        "grantee": str(grantee or ""),
                        "privilege": str(priv_type or ""),
                        "is_grantable": str(is_grantable or "NO").upper() == "YES",
                    }
                )
        finally:
            client.close()
        return {"users": users, "privileges": privileges, "error": ""}

    def collect_configuration(self) -> DatabaseSnapshot:
        snap = DatabaseSnapshot(
            engine=self.engine_name,
            host=self.target.host,
            port=self._port(),
            database_name=self.target.database_name,
        )

        # Parse white-box config files (my.cnf / my.ini)
        for cfg_path_str in self.target.config_files:
            p = Path(cfg_path_str)
            parsed = parse_ini_style_config(p)
            if parsed:
                snap.parsed_config_files[cfg_path_str] = parsed
                snap.configuration.update(parsed)

        # Live network probes if host is reachable
        if self.target.host and self.target.host != "config-only":
            try:
                engine, version, banner = self.identify_engine_and_version()
                snap.engine = engine
                snap.version = version
                snap.banner = banner
                snap.auth_info = self.identify_authentication_methods()
                snap.tls_info = self.inspect_tls()
                snap.protocol_profile = MySQLProtocolEngine(self).inspect_protocol()
                snap.build_edition = snap.protocol_profile.build_edition
            except Exception as exc:
                snap.warnings.append(f"Unauthenticated probe failed: {exc}")

            # Authenticated deep queries if credentials or anonymous access succeeded
            if self.credentials.get("username") or snap.auth_info.anonymous_allowed:
                try:
                    client, err = self._open_authenticated()
                    if client is None:
                        snap.warnings.append(f"Authenticated query unavailable: {err}")
                    else:
                        try:
                            _, var_rows, _ = client.query(
                                "SHOW VARIABLES WHERE Variable_name IN ("
                                "'version','version_comment','have_ssl','require_secure_transport',"
                                "'local_infile','secure_file_priv','general_log','general_log_file',"
                                "'log_error','bind_address','validate_password.policy',"
                                "'default_authentication_plugin','skip_grant_tables','expire_logs_days',"
                                "'binlog_expire_logs_seconds','tls_version')"
                            )
                            for k, v in var_rows:
                                snap.configuration[str(k)] = str(v or "")
                            if "version" in snap.configuration:
                                snap.version = snap.configuration["version"].split("-")[0]

                            # Users & privileges
                            _, urows, uerr = client.query(
                                "SELECT User, Host, plugin, account_locked, password_expired, "
                                "Super_priv, File_priv, Grant_priv, Shutdown_priv "
                                "FROM mysql.user LIMIT 200"
                            )
                            if not uerr:
                                for u, h, plug, locked, expired, sup, fpriv, gpriv, spriv in urows:
                                    is_super = str(sup or "N").upper() == "Y"
                                    snap.users.append(
                                        {
                                            "username": str(u or ""),
                                            "host": str(h or ""),
                                            "auth_mechanism": str(plug or ""),
                                            "account_locked": str(locked or "N").upper() == "Y",
                                            "password_expired": str(expired or "N").upper() == "Y",
                                            "is_superuser": is_super,
                                            "file_priv": str(fpriv or "N").upper() == "Y",
                                            "grant_priv": str(gpriv or "N").upper() == "Y",
                                            "shutdown_priv": str(spriv or "N").upper() == "Y",
                                        }
                                    )

                            # Cross-database mysql.db grants
                            _, db_priv_rows, _ = client.query(
                                "SELECT User, Host, Db, Grant_priv FROM mysql.db LIMIT 200"
                            )
                            for du, dh, ddb, dg in db_priv_rows:
                                snap.privileges.append(
                                    {
                                        "type": "cross_db_grant",
                                        "grantee": f"{du}@{dh}",
                                        "database": str(ddb),
                                        "is_grantable": str(dg or "N").upper() == "Y",
                                    }
                                )

                            # UDFs, Triggers & Routines (including routine bodies for unsafe dynamic SQL)
                            _, udf_rows, _ = client.query("SELECT name, dl, type FROM mysql.func LIMIT 100")
                            for name, dl, ftype in udf_rows:
                                snap.procedures_and_extensions.append(
                                    {"kind": "udf", "name": str(name), "library": str(dl), "type": str(ftype)}
                                )
                            _, proc_rows, _ = client.query(
                                "SELECT ROUTINE_SCHEMA, ROUTINE_NAME, ROUTINE_TYPE, SECURITY_TYPE, ROUTINE_DEFINITION "
                                "FROM information_schema.ROUTINES "
                                "WHERE ROUTINE_SCHEMA NOT IN ('mysql','sys','information_schema','performance_schema') LIMIT 100"
                            )
                            for row_p in proc_rows:
                                schema, rname, rtype, sec_type = row_p[:4]
                                rdef = row_p[4] if len(row_p) > 4 else ""
                                snap.procedures_and_extensions.append(
                                    {
                                        "kind": "routine",
                                        "schema": str(schema),
                                        "name": str(rname),
                                        "type": str(rtype),
                                        "security_type": str(sec_type),
                                        "sql": str(rdef or ""),
                                    }
                                )
                            _, trg_rows, _ = client.query(
                                "SELECT TRIGGER_SCHEMA, TRIGGER_NAME, EVENT_OBJECT_TABLE, ACTION_STATEMENT "
                                "FROM information_schema.TRIGGERS "
                                "WHERE TRIGGER_SCHEMA NOT IN ('mysql','sys','information_schema','performance_schema') LIMIT 100"
                            )
                            for tschema, tname, ttbl, tsql in trg_rows:
                                snap.procedures_and_extensions.append(
                                    {
                                        "kind": "trigger",
                                        "schema": str(tschema),
                                        "name": str(tname),
                                        "table": str(ttbl),
                                        "sql": str(tsql or ""),
                                    }
                                )

                            # Audit, lockout (connection_control) & keyring plugins
                            _, plug_rows, _ = client.query(
                                "SELECT PLUGIN_NAME, PLUGIN_STATUS FROM information_schema.PLUGINS "
                                "WHERE PLUGIN_NAME LIKE '%audit%' OR PLUGIN_NAME LIKE '%validate_password%' "
                                "OR PLUGIN_NAME LIKE '%connection_control%' OR PLUGIN_NAME LIKE '%keyring%' "
                                "OR PLUGIN_NAME LIKE '%ldap%'"
                            )
                            snap.audit_settings["audit_plugins"] = [
                                {"name": str(n), "status": str(s)} for n, s in plug_rows
                            ]
                            snap.audit_settings["general_log"] = snap.configuration.get("general_log", "OFF")
                            snap.audit_settings["log_retention_days"] = snap.configuration.get(
                                "expire_logs_days", snap.configuration.get("binlog_expire_logs_seconds", "")
                            )
                            snap.configuration["connection_control_active"] = any(
                                "connection_control" in str(n).lower() and str(s).upper() == "ACTIVE"
                                for n, s in plug_rows
                            )
                            snap.configuration["keyring_active"] = any(
                                "keyring" in str(n).lower() and str(s).upper() == "ACTIVE"
                                for n, s in plug_rows
                            )
                            snap.configuration["ldap_plugin_active"] = any(
                                "ldap" in str(n).lower() and str(s).upper() == "ACTIVE"
                                for n, s in plug_rows
                            )

                            # Linked / FEDERATED servers
                            _, srv_rows, _ = client.query(
                                "SELECT Server_name, Host, Db, Username, Port FROM mysql.servers LIMIT 50"
                            )
                            for sname, shost, sdb, suser, sport in srv_rows:
                                snap.linked_systems.append(
                                    {
                                        "type": "mysql_federated_server",
                                        "name": str(sname),
                                        "host": str(shost),
                                        "database": str(sdb),
                                        "username": str(suser),
                                        "port": str(sport),
                                    }
                                )

                            # Sensitive column metadata discovery (schema only, no data dump!)
                            _, col_rows, _ = client.query(
                                "SELECT TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME, DATA_TYPE "
                                "FROM information_schema.COLUMNS "
                                "WHERE TABLE_SCHEMA NOT IN ('mysql','information_schema','performance_schema','sys') "
                                "LIMIT 300"
                            )
                            for ts, tn, cn, dt in col_rows:
                                if any(tok in str(cn).lower() for tok in _SENSITIVE_COL_TOKENS):
                                    snap.sensitive_columns.append(
                                        {"schema": str(ts), "table": str(tn), "column": str(cn), "type": str(dt)}
                                    )
                        finally:
                            client.close()
                except Exception as exc:
                    snap.warnings.append(f"Deep inspection error: {exc}")

        snap.encryption_settings = {
            "tls_supported": snap.tls_info.supported,
            "require_secure_transport": snap.configuration.get("require_secure_transport", "OFF"),
            "tde_enabled": bool(snap.configuration.get("early_plugin_load", "")),
        }
        return snap

    def close(self) -> None:
        self._connected = False


class MariaDBConnector(MySQLConnector):
    """Dedicated connector for MariaDB security architecture."""

    engine_name = "mariadb"
    default_port = 3306
