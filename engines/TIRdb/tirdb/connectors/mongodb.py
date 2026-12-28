"""Engine-specific MongoDB security connector (OP_MSG BSON wire client + mongod.conf analysis)."""

from __future__ import annotations

import hashlib
import socket
import time
from pathlib import Path
from typing import Any

from .base import (
    AuthProbeResult,
    DatabaseConnector,
    DatabaseSnapshot,
    ProtocolValidationEngine,
    ProtocolValidationProfile,
    QueryResult,
    TLSInspectionResult,
    inspect_tls_socket,
)
from .config_parsers import parse_yaml_or_json_config
from .wire.mongo_wire import MongoWireClient

try:
    import pymongo  # type: ignore[import-not-found]
except ImportError:
    pymongo = None


class MongoDBProtocolEngine(ProtocolValidationEngine):
    """Dedicated MongoDB BSON OP_MSG protocol validation engine."""

    def __init__(self, connector: "MongoDBConnector") -> None:
        self.connector = connector

    def inspect_protocol(self) -> ProtocolValidationProfile:
        t0 = time.monotonic()
        wire = self.connector._wire()
        hello = {}
        ld = {}
        try:
            hello = wire.run_command({"hello": 1})
            ld = wire.run_command({"listDatabases": 1})
        except Exception:
            pass
        finally:
            wire.close()
        rtt_ms = round((time.monotonic() - t0) * 1000.0, 2)
        mechs = [str(m) for m in (hello.get("saslSupportedMechs") or [])]
        caps = [f"maxWireVersion={hello.get('maxWireVersion', 'unknown')}"]
        insecure: list[str] = []
        if ld.get("ok") == 1 or "databases" in ld:
            insecure.append("Unauthenticated OP_MSG listDatabases permitted")
        if any("scram-sha-1" in m.lower() for m in mechs):
            insecure.append("Legacy SCRAM-SHA-1 supported alongside SCRAM-SHA-256")
        fp_seed = f"mongodb|{hello.get('maxWireVersion')}|{sorted(mechs)}|{bool(ld.get('ok') == 1)}"
        return ProtocolValidationProfile(
            engine="mongodb",
            protocol_version=f"MongoDB OP_MSG wire v{hello.get('maxWireVersion', '?')}",
            build_edition="MongoDB Server",
            handshake_rtt_ms=rtt_ms,
            server_capabilities=caps,
            advertised_auth_mechanisms=mechs or ["SCRAM-SHA-256"],
            protocol_error_analysis={"listDatabases_code": ld.get("code"), "errmsg": ld.get("errmsg", "")},
            insecure_protocol_flags=insecure,
            connection_behavior="OP_MSG BSON Command Framing",
            response_fingerprint=hashlib.sha256(fp_seed.encode("utf-8")).hexdigest()[:16],
        )


class MongoDBConnector(DatabaseConnector):
    """Dedicated connector for MongoDB security controls (unauth access, roles, JS/NoSQL exposure, TLS)."""

    engine_name = "mongodb"
    default_port = 27017

    def _port(self) -> int:
        return int(self.target.port or self.default_port)

    def _wire(self) -> MongoWireClient:
        return MongoWireClient(
            host=self.target.host,
            port=self._port(),
            timeout=self.safety_options.connect_timeout_sec,
            use_tls=self.target.use_tls,
        )

    def validate_connection(self) -> tuple[bool, str]:
        self._guard_request()
        if self.target.host == "config-only" and self.target.config_files:
            return True, "White-box MongoDB configuration target"
        client = self._wire()
        try:
            doc = client.run_command({"hello": 1})
            if doc.get("ok"):
                return True, f"MongoDB reachable on port {self._port()}"
            return False, str(doc.get("errmsg", "MongoDB hello command failed"))
        except Exception as exc:
            return False, str(exc)
        finally:
            client.close()

    def identify_engine_and_version(self) -> tuple[str, str, str]:
        self._guard_request()
        client = self._wire()
        try:
            build = client.run_command({"buildInfo": 1})
            ver = str(build.get("version") or "Unknown")
            return "mongodb", ver, f"MongoDB {ver}"
        except Exception:
            return "mongodb", "Unknown", ""
        finally:
            client.close()

    def identify_authentication_methods(self) -> AuthProbeResult:
        self._guard_request()
        res = AuthProbeResult()
        client = self._wire()
        try:
            hello = client.run_command({"hello": 1})
            mechs = hello.get("saslSupportedMechs")
            if isinstance(mechs, list):
                res.mechanisms = [str(m) for m in mechs]
            else:
                res.mechanisms = ["SCRAM-SHA-256"]

            # Test if listDatabases succeeds without authentication
            ld = client.run_command({"listDatabases": 1})
            if ld.get("ok") == 1 or ld.get("ok") is True or "databases" in ld:
                res.authentication_required = False
                res.anonymous_allowed = True
                res.authenticated = True
                res.authenticated_user = "<unauthenticated>"
                res.weak_mechanisms.append("Authorization disabled / unauthenticated admin access")
            else:
                res.authentication_required = True
        except Exception as exc:
            res.error = str(exc)
        finally:
            client.close()
        return res

    def inspect_tls(self) -> TLSInspectionResult:
        self._guard_request()
        try:
            with socket.create_connection(
                (self.target.host, self._port()), timeout=self.safety_options.connect_timeout_sec
            ) as sock:
                return inspect_tls_socket(sock, self.target.host, timeout=self.safety_options.connect_timeout_sec)
        except Exception as exc:
            return TLSInspectionResult(supported=False, error=str(exc))

    def attempt_login(self, username: str, password: str) -> tuple[bool, str]:
        self._guard_request()
        wire = self._wire()
        try:
            ok, msg = wire.authenticate_scram_sha256(
                username=username,
                password=password,
                auth_db=self.target.database_name or "admin",
            )
            if ok:
                return True, msg
        except Exception:
            pass
        finally:
            wire.close()

        if pymongo is not None:
            try:
                client = pymongo.MongoClient(
                    host=self.target.host,
                    port=self._port(),
                    username=username,
                    password=password,
                    authSource=self.target.database_name or "admin",
                    serverSelectionTimeoutMS=int(self.safety_options.connect_timeout_sec * 1000),
                    tls=self.target.use_tls,
                )
                client.admin.command("connectionStatus")
                client.close()
                return True, "Authenticated via pymongo"
            except Exception as exc:
                return False, str(exc)
        return False, "MongoDB authentication rejected"

    def execute_safe_query(self, query: str, params: tuple[Any, ...] | None = None) -> QueryResult:
        """Execute a read-only MongoDB JSON command (e.g. '{\"buildInfo\": 1}')."""
        self._guard_request()
        import json

        try:
            cmd = json.loads(query)
        except Exception:
            return QueryResult(error="MongoDB execute_safe_query expects JSON command document")
        if not isinstance(cmd, dict):
            return QueryResult(error="Command must be a JSON object")
        allowed_cmds = {"hello", "ismaster", "buildinfo", "connectionstatus", "listdatabases", "usersinfo", "getparameter"}
        first_key = next(iter(cmd.keys()), "").lower()
        if self.safety_options.read_only and first_key not in allowed_cmds:
            return QueryResult(error=f"Blocked non-read-only MongoDB command '{first_key}'")
        wire = self._wire()
        try:
            doc = wire.run_command(cmd, database=self.target.database_name or "admin")
            return QueryResult(columns=list(doc.keys()), rows=[tuple(doc.values())], row_count=1, raw=doc)
        except Exception as exc:
            return QueryResult(error=str(exc))
        finally:
            wire.close()

    def _open_authenticated_wire(self) -> MongoWireClient:
        wire = self._wire()
        username = str(self.credentials.get("username") or self.target.username or "")
        password = str(self.credentials.get("password") or "")
        if username:
            try:
                wire.authenticate_scram_sha256(
                    username=username,
                    password=password,
                    auth_db=self.target.database_name or "admin",
                )
            except Exception:
                pass
        return wire

    def enumerate_permissions(self) -> dict[str, Any]:
        self._guard_request()
        users: list[dict[str, Any]] = []
        wire = self._open_authenticated_wire()
        try:
            doc = wire.run_command({"usersInfo": 1}, database=self.target.database_name or "admin")
            for u in doc.get("users", []) or []:
                roles = [r.get("role", "") for r in u.get("roles", []) if isinstance(r, dict)]
                is_super = any(r in ("root", "userAdminAnyDatabase", "dbOwner", "__system") for r in roles)
                users.append(
                    {
                        "username": str(u.get("user", "")),
                        "database": str(u.get("db", "")),
                        "roles": roles,
                        "is_superuser": is_super,
                    }
                )
            return {"users": users, "privileges": [], "error": ""}
        except Exception as exc:
            return {"users": users, "privileges": [], "error": str(exc)}
        finally:
            wire.close()

    def collect_configuration(self) -> DatabaseSnapshot:
        snap = DatabaseSnapshot(
            engine=self.engine_name,
            host=self.target.host,
            port=self._port(),
            database_name=self.target.database_name or "admin",
        )
        for cfg_path_str in self.target.config_files:
            parsed = parse_yaml_or_json_config(Path(cfg_path_str))
            if parsed:
                snap.parsed_config_files[cfg_path_str] = parsed
                snap.configuration.update(parsed)

        if self.target.host and self.target.host != "config-only":
            try:
                _, ver, banner = self.identify_engine_and_version()
                snap.version = ver
                snap.banner = banner
                snap.auth_info = self.identify_authentication_methods()
                snap.tls_info = self.inspect_tls()
                snap.protocol_profile = MongoDBProtocolEngine(self).inspect_protocol()
                snap.build_edition = snap.protocol_profile.build_edition
            except Exception as exc:
                snap.warnings.append(f"MongoDB probe failed: {exc}")

            wire = self._open_authenticated_wire()
            try:
                ld = wire.run_command({"listDatabases": 1})
                if isinstance(ld.get("databases"), list):
                    snap.configuration["exposed_databases"] = [
                        d.get("name") for d in ld["databases"] if isinstance(d, dict)
                    ]
                perms = self.enumerate_permissions()
                snap.users = perms["users"]
                gp = wire.run_command({"getParameter": 1, "javascriptEnabled": 1, "authenticationMechanisms": 1})
                if gp.get("ok"):
                    snap.configuration["javascriptEnabled"] = gp.get("javascriptEnabled", True)
                    snap.configuration["authenticationMechanisms"] = gp.get("authenticationMechanisms", [])
                opts = wire.run_command({"getCmdLineOpts": 1})
                if opts.get("ok") and isinstance(opts.get("parsed"), dict):
                    snap.configuration.update(opts["parsed"])
            except Exception as exc:
                snap.warnings.append(f"MongoDB config query skipped: {exc}")
            finally:
                wire.close()

        sec_cfg = snap.configuration.get("security", {})
        net_cfg = snap.configuration.get("net", {})
        snap.encryption_settings = {
            "tls_supported": snap.tls_info.supported,
            "tls_mode": net_cfg.get("tls", {}).get("mode", "disabled") if isinstance(net_cfg, dict) else "disabled",
        }
        snap.audit_settings = {
            "auditLog": snap.configuration.get("auditLog", {}),
        }
        if isinstance(sec_cfg, dict) and "authorization" in sec_cfg:
            snap.configuration["authorization"] = sec_cfg["authorization"]
        return snap

    def close(self) -> None:
        self._connected = False
