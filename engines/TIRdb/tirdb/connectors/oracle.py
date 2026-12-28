"""Engine-specific Oracle Database security connector (TNS listener, PL/SQL, roles, DB links, sqlnet.ora)."""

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
from .config_parsers import parse_oracle_ora_config
from .wire.oracle_wire import OracleWireClient

try:
    import oracledb  # type: ignore[import-not-found]
except ImportError:
    oracledb = None


class OracleProtocolEngine(ProtocolValidationEngine):
    """Dedicated Oracle TNS protocol validation engine."""

    def __init__(self, connector: "OracleConnector") -> None:
        self.connector = connector

    def inspect_protocol(self) -> ProtocolValidationProfile:
        t0 = time.monotonic()
        tns = self.connector._wire().probe_listener(self.connector.target.database_name or "ORCL")
        rtt_ms = round((time.monotonic() - t0) * 1000.0, 2)
        svcs = self.connector._wire().discover_services() if tns.reachable else []
        insecure: list[str] = []
        if tns.unauth_command_exposed:
            insecure.append("TNS Listener permits unauthenticated COMMAND=version/status queries")
        if self.connector._port() == 1521:
            insecure.append("Plaintext TNS port 1521 active (verify TCPS 2484 enforcement)")
        fp_seed = f"oracle|{tns.packet_type}|{tns.tns_version}|{svcs}"
        return ProtocolValidationProfile(
            engine="oracle",
            protocol_version=f"Oracle TNS ({tns.tns_version or 'TNS'})",
            build_edition="Oracle Database",
            handshake_rtt_ms=rtt_ms,
            server_capabilities=[f"DiscoveredServices={svcs}"],
            advertised_auth_mechanisms=["O5LOGON/O7L"],
            protocol_error_analysis={"tns_packet_type": tns.packet_type, "refused_reason": tns.refused_reason},
            insecure_protocol_flags=insecure,
            connection_behavior="TNS CONNECT -> ACCEPT/REFUSE",
            response_fingerprint=hashlib.sha256(fp_seed.encode("utf-8")).hexdigest()[:16],
        )


class OracleConnector(DatabaseConnector):
    """Dedicated connector for Oracle Database security controls, TNS listener, PL/SQL & DB links."""

    engine_name = "oracle"
    default_port = 1521

    def _port(self) -> int:
        return int(self.target.port or self.default_port)

    def _wire(self) -> OracleWireClient:
        return OracleWireClient(
            host=self.target.host,
            port=self._port(),
            timeout=self.safety_options.connect_timeout_sec,
        )

    def validate_connection(self) -> tuple[bool, str]:
        self._guard_request()
        if self.target.host == "config-only" and self.target.config_files:
            return True, "White-box Oracle configuration target"
        tns = self._wire().probe_listener(self.target.database_name or self.target.instance_name or "ORCL")
        if tns.reachable:
            return True, f"Oracle TNS reachable on port {self._port()} ({tns.listener_banner})"
        return False, tns.refused_reason or "Oracle TNS listener unreachable"

    def identify_engine_and_version(self) -> tuple[str, str, str]:
        self._guard_request()
        tns = self._wire().probe_listener(self.target.database_name or "ORCL")
        return "oracle", tns.tns_version or "Unknown", tns.listener_banner

    def identify_authentication_methods(self) -> AuthProbeResult:
        self._guard_request()
        res = AuthProbeResult(mechanisms=["Oracle Password Auth (O5LOGON/O7L)"])
        tns = self._wire().probe_listener(self.target.database_name or "ORCL")
        if tns.unauth_command_exposed:
            res.weak_mechanisms.append("Unauthenticated TNS listener commands permitted")
        return res

    def inspect_tls(self) -> TLSInspectionResult:
        self._guard_request()
        if self._port() == 2484 or self.target.use_tls:
            import socket

            from .base import inspect_tls_socket

            try:
                with socket.create_connection(
                    (self.target.host, self._port()), timeout=self.safety_options.connect_timeout_sec
                ) as s:
                    return inspect_tls_socket(s, self.target.host, timeout=self.safety_options.connect_timeout_sec)
            except Exception as exc:
                return TLSInspectionResult(supported=False, error=str(exc))
        return TLSInspectionResult(
            supported=False,
            error="Plaintext TNS port 1521 active (TCPS typically 2484)",
        )

    def _open_oracledb(self, username: str, password: str) -> Any:
        if oracledb is None:
            return None
        svc = self.target.database_name or self.target.instance_name or "ORCL"
        dsn = f"{self.target.host}:{self._port()}/{svc}"
        return oracledb.connect(user=username, password=password, dsn=dsn)

    def attempt_login(self, username: str, password: str) -> tuple[bool, str]:
        self._guard_request()
        if oracledb is None:
            return False, "python-oracledb not installed; TNS listener and config assessment available."
        try:
            conn = self._open_oracledb(username, password)
            conn.close()
            return True, "Authenticated via python-oracledb"
        except Exception as exc:
            return False, str(exc)

    def execute_safe_query(self, query: str, params: tuple[Any, ...] | None = None) -> QueryResult:
        self._guard_request()
        allowed, reason = PayloadSafetyValidator.validate_payload(
            query, read_only=self.safety_options.read_only
        )
        if not allowed:
            return QueryResult(error=reason)
        if oracledb is None:
            return QueryResult(error="python-oracledb not installed.")
        try:
            conn = self._open_oracledb(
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
            "SELECT USERNAME, ACCOUNT_STATUS, PROFILE, AUTHENTICATION_TYPE FROM DBA_USERS"
        )
        if not res.error:
            for uname, status, profile, authtype in res.rows:
                users.append(
                    {
                        "username": str(uname),
                        "account_locked": "LOCKED" in str(status).upper(),
                        "profile": str(profile or ""),
                        "auth_mechanism": str(authtype or ""),
                        "is_superuser": str(uname).upper() in ("SYS", "SYSTEM"),
                    }
                )
        priv_res = self.execute_safe_query(
            "SELECT GRANTEE, GRANTED_ROLE, ADMIN_OPTION FROM DBA_ROLE_PRIVS "
            "WHERE GRANTED_ROLE IN ('DBA','SYSDBA','IMP_FULL_DATABASE')"
        )
        for grantee, role, admin_opt in priv_res.rows:
            privileges.append({"grantee": str(grantee), "privilege": str(role), "is_grantable": str(admin_opt) == "YES"})
        return {"users": users, "privileges": privileges, "error": res.error}

    def collect_configuration(self) -> DatabaseSnapshot:
        snap = DatabaseSnapshot(
            engine=self.engine_name,
            host=self.target.host,
            port=self._port(),
            database_name=self.target.database_name or "ORCL",
        )
        for cfg_path_str in self.target.config_files:
            parsed = parse_oracle_ora_config(Path(cfg_path_str))
            if parsed:
                snap.parsed_config_files[cfg_path_str] = parsed
                snap.configuration.update(parsed)

        if self.target.host and self.target.host != "config-only":
            tns = self._wire().probe_listener(self.target.database_name or "ORCL")
            if tns.reachable:
                snap.version = tns.tns_version or "Unknown"
                snap.banner = tns.listener_banner
                snap.configuration["tns_unauth_command_exposed"] = tns.unauth_command_exposed
                svcs = self._wire().discover_services()
                if svcs:
                    snap.configuration["oracle_discovered_services"] = svcs
                    snap.instance_name = svcs[0]
                snap.auth_info = self.identify_authentication_methods()
                snap.tls_info = self.inspect_tls()
                snap.protocol_profile = OracleProtocolEngine(self).inspect_protocol()
                snap.build_edition = snap.protocol_profile.build_edition
            else:
                snap.warnings.append(f"TNS probe failed: {tns.refused_reason}")

            if self.credentials.get("username") and oracledb is not None:
                perms = self.enumerate_permissions()
                snap.users = perms["users"]
                snap.privileges = perms["privileges"]

                prof = self.execute_safe_query(
                    "SELECT PROFILE, RESOURCE_NAME, LIMIT FROM DBA_PROFILES "
                    "WHERE RESOURCE_NAME IN ('FAILED_LOGIN_ATTEMPTS','PASSWORD_LIFE_TIME','PASSWORD_LOCK_TIME')"
                )
                snap.configuration["oracle_profiles"] = [
                    {"profile": str(prof_name), "resource": str(res_name), "limit": str(lim_val)}
                    for prof_name, res_name, lim_val in prof.rows
                ]
                tde_w = self.execute_safe_query("SELECT STATUS FROM V$ENCRYPTION_WALLET")
                if tde_w.rows:
                    snap.configuration["oracle_tde_wallet_status"] = str(tde_w.rows[0][0])
                aud_p = self.execute_safe_query(
                    "SELECT VALUE FROM V$PARAMETER WHERE NAME = 'audit_trail'"
                )
                if aud_p.rows:
                    snap.configuration["AUDIT_TRAIL"] = str(aud_p.rows[0][0])
                src = self.execute_safe_query(
                    "SELECT OWNER, NAME, TEXT FROM ALL_SOURCE "
                    "WHERE OWNER NOT IN ('SYS','SYSTEM') AND UPPER(TEXT) LIKE '%EXECUTE IMMEDIATE%'"
                )
                for owner, name, txt in src.rows:
                    snap.procedures_and_extensions.append(
                        {"kind": "routine", "schema": str(owner), "name": str(name), "sql": str(txt or "")}
                    )

                links = self.execute_safe_query("SELECT OWNER, DB_LINK, USERNAME, HOST FROM DBA_DB_LINKS")
                for owner, dblink, uname, host in links.rows:
                    snap.linked_systems.append(
                        {
                            "type": "oracle_db_link",
                            "owner": str(owner),
                            "name": str(dblink),
                            "username": str(uname or ""),
                            "host": str(host or ""),
                        }
                    )
                pkgs = self.execute_safe_query(
                    "SELECT GRANTEE, TABLE_NAME, PRIVILEGE FROM DBA_TAB_PRIVS "
                    "WHERE TABLE_NAME IN ('UTL_FILE','UTL_HTTP','UTL_TCP','DBMS_SCHEDULER','UTL_INADDR') "
                    "AND GRANTEE = 'PUBLIC'"
                )
                for grantee, pkg, priv in pkgs.rows:
                    snap.procedures_and_extensions.append(
                        {"kind": "oracle_public_package", "grantee": str(grantee), "name": str(pkg), "privilege": str(priv)}
                    )

        snap.audit_settings = {
            "audit_trail": snap.configuration.get("AUDIT_TRAIL", "UNKNOWN"),
        }
        snap.encryption_settings = {
            "tls_supported": snap.tls_info.supported,
            "sqlnet_encryption_server": snap.configuration.get("SQLNET.ENCRYPTION_SERVER", ""),
        }
        return snap

    def close(self) -> None:
        self._connected = False
