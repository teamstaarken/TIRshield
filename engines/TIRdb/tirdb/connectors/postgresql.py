"""Engine-specific PostgreSQL security connector."""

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
    enumerate_weak_tls_support,
)
from .config_parsers import parse_ini_style_config, parse_pg_hba_conf
from .wire.postgres_wire import PostgresWireClient

try:
    import psycopg  # type: ignore[import-not-found]
except ImportError:
    psycopg = None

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


class PostgreSQLProtocolEngine(ProtocolValidationEngine):
    """Dedicated PostgreSQL v3.0 wire protocol validation engine."""

    def __init__(self, connector: "PostgreSQLConnector") -> None:
        self.connector = connector

    def inspect_protocol(self) -> ProtocolValidationProfile:
        t0 = time.monotonic()
        mechs, unauth, err = self.connector._client().probe_auth_methods(
            username="tirdb_probe_nonexistent",
            database=self.connector.target.database_name or "postgres",
        )
        rtt_ms = round((time.monotonic() - t0) * 1000.0, 2)
        tls_res = self.connector.inspect_tls()
        caps = ["StartupMessage v3.0", "SSLRequest" if tls_res.supported else "Plaintext-Startup"]
        insecure: list[str] = []
        if not tls_res.supported:
            insecure.append("SSLRequest declined ('N')")
        if unauth:
            insecure.append("Unauthenticated / trust StartupMessage accepted")
        if any("md5" in m.lower() or "password" in m.lower() for m in mechs):
            insecure.append(f"Weak auth advertised: {', '.join(mechs)}")

        fp_seed = f"postgresql|v3|{tls_res.supported}|{sorted(mechs)}"
        return ProtocolValidationProfile(
            engine="postgresql",
            protocol_version="PostgreSQL Wire v3.0",
            build_edition="PostgreSQL Server",
            handshake_rtt_ms=rtt_ms,
            server_capabilities=caps,
            advertised_auth_mechanisms=mechs,
            auth_failure_analysis={"unknown_user_accepted": unauth, "error_reply": err[:180]},
            protocol_error_analysis={"startup_error": err[:180]},
            insecure_protocol_flags=insecure,
            connection_behavior="SSLRequest -> StartupMessage -> Authentication*",
            response_fingerprint=hashlib.sha256(fp_seed.encode("utf-8")).hexdigest()[:16],
        )


class PostgreSQLConnector(DatabaseConnector):
    """Dedicated connector for PostgreSQL security architecture."""

    engine_name = "postgresql"
    default_port = 5432

    def _port(self) -> int:
        return int(self.target.port or self.default_port)

    def _client(self) -> PostgresWireClient:
        return PostgresWireClient(
            host=self.target.host,
            port=self._port(),
            timeout=self.safety_options.connect_timeout_sec,
        )

    def validate_connection(self) -> tuple[bool, str]:
        self._guard_request()
        if self.target.host == "config-only" and self.target.config_files:
            return True, "White-box configuration target"
        try:
            mechs, unauth, err = self._client().probe_auth_methods(
                username=str(self.credentials.get("username") or self.target.username or "postgres"),
                database=self.target.database_name or "postgres",
            )
            if mechs or unauth:
                return True, f"PostgreSQL reachable on port {self._port()} (auth: {', '.join(mechs)})"
            return False, err or "Unable to complete PostgreSQL startup probe"
        except Exception as exc:
            return False, str(exc)

    def identify_engine_and_version(self) -> tuple[str, str, str]:
        self._guard_request()
        if self.credentials.get("username"):
            res = self.execute_safe_query("SHOW server_version")
            if res.rows:
                ver = str(res.rows[0][0] or "").split()[0]
                return "postgresql", ver, f"PostgreSQL {res.rows[0][0]}"
        client = self._client()
        ok, _ = client.connect(
            username=str(self.credentials.get("username") or "postgres"),
            password=str(self.credentials.get("password") or ""),
            database=self.target.database_name or "postgres",
            use_tls=self.target.use_tls,
        )
        ver = client.server_params.get("server_version", "Unknown")
        client.close()
        if ok or ver != "Unknown":
            return "postgresql", ver.split()[0], f"PostgreSQL {ver}"
        return "postgresql", "Unknown", ""

    def identify_authentication_methods(self) -> AuthProbeResult:
        self._guard_request()
        res = AuthProbeResult()
        try:
            mechs, unauth, err = self._client().probe_auth_methods(
                username=str(self.credentials.get("username") or self.target.username or "postgres"),
                database=self.target.database_name or "postgres",
            )
            res.mechanisms = mechs
            res.weak_mechanisms = [
                m for m in mechs if any(w in m.lower() for w in ("trust", "password (cleartext)", "md5"))
            ]
            res.anonymous_allowed = unauth
            res.authentication_required = not unauth
            if unauth:
                res.authenticated = True
                res.authenticated_user = str(self.credentials.get("username") or "postgres")
            if err:
                res.error = err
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
                from .wire.postgres_wire import PG_SSL_REQUEST_CODE

                def _open_pg_tls_sock() -> socket.socket | None:
                    s = socket.create_connection(
                        (self.target.host, self._port()), timeout=self.safety_options.connect_timeout_sec
                    )
                    s.sendall(struct.pack("!II", 8, PG_SSL_REQUEST_CODE))
                    if s.recv(1) == b"S":
                        return s
                    s.close()
                    return None

                enumerate_weak_tls_support(
                    _open_pg_tls_sock,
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
            ok, msg = client.connect(
                username=username,
                password=password,
                database=self.target.database_name or "postgres",
                use_tls=self.target.use_tls,
            )
            if not ok and psycopg is not None and "unsupported" in msg.lower():
                conn = psycopg.connect(
                    host=self.target.host,
                    port=self._port(),
                    user=username,
                    password=password,
                    dbname=self.target.database_name or "postgres",
                    connect_timeout=int(max(1, self.safety_options.connect_timeout_sec)),
                )
                conn.close()
                return True, "Authenticated via psycopg"
            return ok, msg
        except Exception as exc:
            return False, str(exc)
        finally:
            client.close()

    def _open_authenticated(self) -> tuple[PostgresWireClient | None, str]:
        username = str(self.credentials.get("username") or self.target.username or "postgres")
        password = str(self.credentials.get("password") or "")
        client = self._client()
        ok, msg = client.connect(
            username=username,
            password=password,
            database=self.target.database_name or "postgres",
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
            return QueryResult(error="Pass validated static SQL for wire SimpleQuery.")
        client, err = self._open_authenticated()
        if client is None:
            return QueryResult(error=err)
        try:
            cols, rows, qerr = client.query(query, max_rows=200)
            return QueryResult(columns=cols, rows=rows, row_count=len(rows), error=qerr)
        except Exception as exc:
            return QueryResult(error=str(exc))
        finally:
            client.close()

    def enumerate_permissions(self) -> dict[str, Any]:
        self._guard_request()
        users: list[dict[str, Any]] = []
        privileges: list[dict[str, Any]] = []
        client, err = self._open_authenticated()
        if client is None:
            return {"users": users, "privileges": privileges, "error": err}
        try:
            _, rows, qerr = client.query(
                "SELECT rolname, rolsuper, rolcreaterole, rolcreatedb, rolcanlogin, rolbypassrls, rolvaliduntil "
                "FROM pg_roles ORDER BY rolname LIMIT 200"
            )
            if not qerr:
                for rname, rsup, rcrole, rcdb, rlogin, rbypass, rvalid in rows:
                    users.append(
                        {
                            "username": str(rname),
                            "is_superuser": str(rsup).lower() in ("t", "true", "1"),
                            "can_create_role": str(rcrole).lower() in ("t", "true", "1"),
                            "can_create_db": str(rcdb).lower() in ("t", "true", "1"),
                            "can_login": str(rlogin).lower() in ("t", "true", "1"),
                            "bypass_rls": str(rbypass).lower() in ("t", "true", "1"),
                            "valid_until": str(rvalid or ""),
                        }
                    )
            _, mrows, _ = client.query(
                "SELECT r.rolname AS role, m.rolname AS member "
                "FROM pg_auth_members am JOIN pg_roles r ON am.roleid=r.oid JOIN pg_roles m ON am.member=m.oid LIMIT 300"
            )
            for role_name, member_name in mrows:
                privileges.append({"role": str(role_name), "member": str(member_name), "type": "role_membership"})
        finally:
            client.close()
        return {"users": users, "privileges": privileges, "error": ""}

    def collect_configuration(self) -> DatabaseSnapshot:
        snap = DatabaseSnapshot(
            engine=self.engine_name,
            host=self.target.host,
            port=self._port(),
            database_name=self.target.database_name or "postgres",
        )

        for cfg_path_str in self.target.config_files:
            p = Path(cfg_path_str)
            if "hba" in p.name.lower():
                hba_rules = parse_pg_hba_conf(p)
                snap.parsed_config_files[cfg_path_str] = {"pg_hba_rules": hba_rules}
                snap.configuration["pg_hba_rules"] = hba_rules
            else:
                parsed = parse_ini_style_config(p)
                if parsed:
                    snap.parsed_config_files[cfg_path_str] = parsed
                    snap.configuration.update(parsed)

        if self.target.host and self.target.host != "config-only":
            try:
                snap.auth_info = self.identify_authentication_methods()
                snap.tls_info = self.inspect_tls()
                _, ver, banner = self.identify_engine_and_version()
                snap.version = ver
                snap.banner = banner
                snap.protocol_profile = PostgreSQLProtocolEngine(self).inspect_protocol()
                snap.build_edition = snap.protocol_profile.build_edition
            except Exception as exc:
                snap.warnings.append(f"PostgreSQL pre-auth check failed: {exc}")

            if self.credentials.get("username") or snap.auth_info.anonymous_allowed:
                client, err = self._open_authenticated()
                if client is None:
                    snap.warnings.append(f"Authenticated query unavailable: {err}")
                else:
                    try:
                        _, srows, _ = client.query(
                            "SELECT name, setting FROM pg_settings WHERE name IN ("
                            "'server_version','ssl','password_encryption','listen_addresses',"
                            "'log_connections','log_disconnections','log_statement','log_duration',"
                            "'pgaudit.log','shared_preload_libraries','row_security',"
                            "'log_rotation_age','ssl_min_protocol_version')"
                        )
                        for k, v in srows:
                            snap.configuration[str(k)] = str(v or "")
                        if "server_version" in snap.configuration:
                            snap.version = snap.configuration["server_version"].split()[0]

                        perms = self.enumerate_permissions()
                        snap.users = perms["users"]
                        snap.privileges = perms["privileges"]

                        _, pub_rows, _ = client.query(
                            "SELECT table_schema, table_name, privilege_type FROM information_schema.role_table_grants "
                            "WHERE grantee = 'PUBLIC' AND table_schema NOT IN ('pg_catalog','information_schema') LIMIT 100"
                        )
                        for ts, tn, pt in pub_rows:
                            snap.privileges.append(
                                {
                                    "type": "public_grant",
                                    "grantee": "PUBLIC",
                                    "object": f"{ts}.{tn}",
                                    "privilege": str(pt),
                                }
                            )

                        _, ext_rows, _ = client.query(
                            "SELECT extname, extversion FROM pg_extension LIMIT 100"
                        )
                        for ename, ever in ext_rows:
                            snap.procedures_and_extensions.append(
                                {"kind": "extension", "name": str(ename), "version": str(ever)}
                            )

                        _, def_rows, _ = client.query(
                            "SELECT n.nspname, p.proname, p.prosecdef, p.prosrc "
                            "FROM pg_proc p JOIN pg_namespace n ON p.pronamespace=n.oid "
                            "WHERE n.nspname NOT IN ('pg_catalog','information_schema') LIMIT 100"
                        )
                        for row_d in def_rows:
                            nsp, pname, psec = row_d[:3]
                            psrc = row_d[3] if len(row_d) > 3 else ""
                            is_def = str(psec).lower() in ("t", "true", "1")
                            snap.procedures_and_extensions.append(
                                {
                                    "kind": "routine",
                                    "schema": str(nsp),
                                    "name": str(pname),
                                    "security_type": "DEFINER" if is_def else "INVOKER",
                                    "sql": str(psrc or ""),
                                }
                            )

                        _, fdw_rows, _ = client.query(
                            "SELECT s.srvname, f.fdwname, s.srvoptions "
                            "FROM pg_foreign_server s JOIN pg_foreign_data_wrapper f ON s.srvfdw=f.oid LIMIT 50"
                        )
                        for sname, fname, sopts in fdw_rows:
                            snap.linked_systems.append(
                                {
                                    "type": "postgres_fdw",
                                    "name": str(sname),
                                    "wrapper": str(fname),
                                    "options": str(sopts or ""),
                                }
                            )
                        _, umap_rows, _ = client.query(
                            "SELECT umuser::regrole::text, srvname, umoptions::text FROM pg_user_mappings LIMIT 50"
                        )
                        for urole, sname, uopts in umap_rows:
                            if "password" in str(uopts).lower():
                                snap.linked_systems.append(
                                    {
                                        "type": "postgres_fdw_stored_credential",
                                        "name": f"{urole}@{sname}",
                                        "username": str(urole),
                                        "host": str(sname),
                                    }
                                )

                        _, col_rows, _ = client.query(
                            "SELECT table_schema, table_name, column_name, data_type "
                            "FROM information_schema.columns "
                            "WHERE table_schema NOT IN ('pg_catalog','information_schema') LIMIT 300"
                        )
                        for ts, tn, cn, dt in col_rows:
                            if any(tok in str(cn).lower() for tok in _SENSITIVE_COL_TOKENS):
                                snap.sensitive_columns.append(
                                    {"schema": str(ts), "table": str(tn), "column": str(cn), "type": str(dt)}
                                )
                    finally:
                        client.close()

        snap.audit_settings = {
            "log_connections": snap.configuration.get("log_connections", "off"),
            "log_disconnections": snap.configuration.get("log_disconnections", "off"),
            "log_statement": snap.configuration.get("log_statement", "none"),
            "pgaudit": "pgaudit" in str(snap.configuration.get("shared_preload_libraries", "")).lower(),
            "log_rotation_age": snap.configuration.get("log_rotation_age", ""),
        }
        snap.encryption_settings = {
            "tls_supported": snap.tls_info.supported,
            "ssl_enabled": str(snap.configuration.get("ssl", "off")).lower() == "on",
            "password_encryption": snap.configuration.get("password_encryption", ""),
            "tde_enabled": any(e.get("name") == "pgcrypto" for e in snap.procedures_and_extensions),
        }
        return snap

    def close(self) -> None:
        self._connected = False
