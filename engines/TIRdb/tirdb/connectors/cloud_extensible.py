"""Extensible Section 2.2 connectors (Redis, Elasticsearch/OpenSearch, Cassandra, IBM Db2, Cloud RDS/Azure/GCP)."""

from __future__ import annotations

import socket
from pathlib import Path
from typing import Any

import httpx

from .base import (
    AuthProbeResult,
    DatabaseConnector,
    DatabaseSnapshot,
    QueryResult,
    TLSInspectionResult,
    inspect_tls_socket,
)
from .config_parsers import parse_yaml_or_json_config


class CloudScopeValidator:
    """Validates cloud-specific permissions and scope metadata before assessing cloud databases."""

    @staticmethod
    def validate(target_cloud_meta: dict[str, Any]) -> tuple[bool, str]:
        provider = str(target_cloud_meta.get("provider", "")).lower()
        account_id = str(
            target_cloud_meta.get("account_id")
            or target_cloud_meta.get("subscription_id")
            or target_cloud_meta.get("project_id")
            or ""
        )
        permission_verified = bool(target_cloud_meta.get("cloud_permission_verified", False))
        if not provider or not account_id:
            return False, "Cloud database target requires cloud_metadata.provider and account/subscription/project ID."
        if not permission_verified:
            return (
                False,
                "Cloud-specific authorization not confirmed (set cloud_permission_verified=True after IAM scope verification).",
            )
        return True, f"Cloud scope verified for {provider}:{account_id}"


class RedisConnector(DatabaseConnector):
    """Extensible connector for Redis (RESP PING/INFO/CONFIG unauthenticated & auth checks)."""

    engine_name = "redis"
    default_port = 6379

    def _port(self) -> int:
        return int(self.target.port or self.default_port)

    def _send_resp(self, *args: str) -> str:
        cmd = f"*{len(args)}\r\n" + "".join(f"${len(a)}\r\n{a}\r\n" for a in args)
        with socket.create_connection(
            (self.target.host, self._port()), timeout=self.safety_options.connect_timeout_sec
        ) as s:
            s.settimeout(self.safety_options.connect_timeout_sec)
            s.sendall(cmd.encode("utf-8"))
            return s.recv(8192).decode("utf-8", errors="replace")

    def validate_connection(self) -> tuple[bool, str]:
        self._guard_request()
        try:
            resp = self._send_resp("PING")
            if "+PONG" in resp or "NOAUTH" in resp or "WRONGPASS" in resp:
                return True, f"Redis responding on port {self._port()}"
            return False, resp[:120]
        except Exception as exc:
            return False, str(exc)

    def identify_engine_and_version(self) -> tuple[str, str, str]:
        self._guard_request()
        try:
            info = self._send_resp("INFO", "server")
            for line in info.splitlines():
                if line.startswith("redis_version:"):
                    ver = line.split(":", 1)[1].strip()
                    return "redis", ver, f"Redis {ver}"
        except Exception:
            pass
        return "redis", "Unknown", "Redis"

    def identify_authentication_methods(self) -> AuthProbeResult:
        self._guard_request()
        res = AuthProbeResult(mechanisms=["Redis AUTH / ACL"])
        try:
            resp = self._send_resp("PING")
            if resp.startswith("+PONG"):
                res.authentication_required = False
                res.anonymous_allowed = True
                res.weak_mechanisms.append("Unauthenticated Redis access (+PONG without AUTH)")
            elif "NOAUTH" in resp:
                res.authentication_required = True
        except Exception as exc:
            res.error = str(exc)
        return res

    def inspect_tls(self) -> TLSInspectionResult:
        self._guard_request()
        try:
            with socket.create_connection(
                (self.target.host, self._port()), timeout=self.safety_options.connect_timeout_sec
            ) as s:
                return inspect_tls_socket(s, self.target.host, timeout=self.safety_options.connect_timeout_sec)
        except Exception as exc:
            return TLSInspectionResult(supported=False, error=str(exc))

    def attempt_login(self, username: str, password: str) -> tuple[bool, str]:
        self._guard_request()
        try:
            resp = self._send_resp("AUTH", username, password) if username else self._send_resp("AUTH", password)
            return resp.startswith("+OK"), resp.strip()
        except Exception as exc:
            return False, str(exc)

    def enumerate_permissions(self) -> dict[str, Any]:
        return {"users": [], "privileges": [], "error": ""}

    def collect_configuration(self) -> DatabaseSnapshot:
        snap = DatabaseSnapshot(engine="redis", host=self.target.host, port=self._port())
        _, ver, banner = self.identify_engine_and_version()
        snap.version = ver
        snap.banner = banner
        snap.auth_info = self.identify_authentication_methods()
        snap.tls_info = self.inspect_tls()
        return snap

    def execute_safe_query(self, query: str, params: tuple[Any, ...] | None = None) -> QueryResult:
        return QueryResult(error="Use Redis INFO/PING commands via safe RESP client.")

    def close(self) -> None:
        self._connected = False


class ElasticsearchConnector(DatabaseConnector):
    """Extensible connector for Elasticsearch / OpenSearch HTTP REST access-control inspection."""

    engine_name = "elasticsearch"
    default_port = 9200

    def _base_url(self) -> str:
        scheme = "https" if self.target.use_tls else "http"
        return f"{scheme}://{self.target.host}:{self.target.port or self.default_port}"

    def validate_connection(self) -> tuple[bool, str]:
        self._guard_request()
        try:
            r = httpx.get(self._base_url(), timeout=self.safety_options.connect_timeout_sec, verify=False)
            return r.status_code < 500, f"HTTP {r.status_code}"
        except Exception as exc:
            return False, str(exc)

    def identify_engine_and_version(self) -> tuple[str, str, str]:
        self._guard_request()
        try:
            r = httpx.get(self._base_url(), timeout=self.safety_options.connect_timeout_sec, verify=False)
            data = r.json()
            ver = str(data.get("version", {}).get("number", "Unknown"))
            return "elasticsearch", ver, f"Elasticsearch/OpenSearch {ver}"
        except Exception:
            return "elasticsearch", "Unknown", ""

    def identify_authentication_methods(self) -> AuthProbeResult:
        self._guard_request()
        res = AuthProbeResult(mechanisms=["HTTP Basic / Bearer / TLS PKI"])
        try:
            r = httpx.get(f"{self._base_url()}/_cluster/health", timeout=self.safety_options.connect_timeout_sec, verify=False)
            if r.status_code == 200:
                res.authentication_required = False
                res.anonymous_allowed = True
                res.weak_mechanisms.append("Unauthenticated /_cluster/health access")
        except Exception as exc:
            res.error = str(exc)
        return res

    def inspect_tls(self) -> TLSInspectionResult:
        return TLSInspectionResult(supported=self.target.use_tls)

    def attempt_login(self, username: str, password: str) -> tuple[bool, str]:
        self._guard_request()
        try:
            r = httpx.get(
                f"{self._base_url()}/_cluster/health",
                auth=(username, password),
                timeout=self.safety_options.connect_timeout_sec,
                verify=False,
            )
            return r.status_code == 200, f"HTTP {r.status_code}"
        except Exception as exc:
            return False, str(exc)

    def enumerate_permissions(self) -> dict[str, Any]:
        return {"users": [], "privileges": [], "error": ""}

    def collect_configuration(self) -> DatabaseSnapshot:
        snap = DatabaseSnapshot(
            engine="elasticsearch", host=self.target.host, port=int(self.target.port or 9200)
        )
        _, ver, banner = self.identify_engine_and_version()
        snap.version = ver
        snap.banner = banner
        snap.auth_info = self.identify_authentication_methods()
        return snap

    def execute_safe_query(self, query: str, params: tuple[Any, ...] | None = None) -> QueryResult:
        return QueryResult(error="Use HTTP REST probe methods for Elasticsearch.")

    def close(self) -> None:
        self._connected = False


class ExtensibleGenericConnector(DatabaseConnector):
    """Extensible connector baseline for Cassandra, IBM Db2, and Cloud SQL services (RDS/Azure/GCP)."""

    engine_name = "extensible"
    default_port = 0

    def validate_connection(self) -> tuple[bool, str]:
        self._guard_request()
        if self.target.database_type in ("aws_rds", "azure_sql", "gcp_cloud_sql"):
            ok, msg = CloudScopeValidator.validate(self.target.cloud_metadata)
            if not ok:
                return False, msg
        if self.target.config_files or self.target.cloud_metadata:
            return True, f"Metadata/config evidence validated for {self.target.database_type}"
        port = int(self.target.port or self.default_port)
        if not port:
            return False, "No port or config evidence provided"
        try:
            with socket.create_connection((self.target.host, port), timeout=self.safety_options.connect_timeout_sec):
                return True, f"TCP port {port} reachable"
        except Exception as exc:
            return False, str(exc)

    def identify_engine_and_version(self) -> tuple[str, str, str]:
        ver = str(self.target.cloud_metadata.get("engine_version", "Unknown"))
        return self.target.database_type, ver, f"{self.target.database_type} {ver}".strip()

    def identify_authentication_methods(self) -> AuthProbeResult:
        return AuthProbeResult(mechanisms=[str(self.target.cloud_metadata.get("auth_mode", "Engine/IAM Auth"))])

    def inspect_tls(self) -> TLSInspectionResult:
        port = int(self.target.port or self.default_port)
        if port and self.target.host not in ("config-only", "cloud-metadata"):
            try:
                with socket.create_connection((self.target.host, port), timeout=self.safety_options.connect_timeout_sec) as s:
                    return inspect_tls_socket(s, self.target.host, timeout=self.safety_options.connect_timeout_sec)
            except Exception as exc:
                return TLSInspectionResult(supported=False, error=str(exc))
        return TLSInspectionResult(supported=bool(self.target.cloud_metadata.get("tls_enforced", False)))

    def attempt_login(self, username: str, password: str) -> tuple[bool, str]:
        return False, f"Direct password login probe requires native protocol plugin for {self.target.database_type}."

    def enumerate_permissions(self) -> dict[str, Any]:
        return {"users": [], "privileges": [], "error": ""}

    def collect_configuration(self) -> DatabaseSnapshot:
        snap = DatabaseSnapshot(
            engine=self.target.database_type,
            host=self.target.host,
            port=int(self.target.port or self.default_port),
            database_name=self.target.database_name,
        )
        for cfg_path in self.target.config_files:
            parsed = parse_yaml_or_json_config(Path(cfg_path))
            if parsed:
                snap.configuration.update(parsed)
        if self.target.cloud_metadata:
            ok, msg = CloudScopeValidator.validate(self.target.cloud_metadata)
            snap.configuration["cloud_scope_valid"] = ok
            snap.configuration["cloud_scope_note"] = msg
            snap.configuration.update(self.target.cloud_metadata)
            if not ok:
                snap.warnings.append(msg)
        snap.version = str(snap.configuration.get("engine_version", "Unknown"))
        snap.encryption_settings = {
            "storage_encrypted": bool(snap.configuration.get("storage_encrypted", False)),
            "backup_encrypted": bool(snap.configuration.get("backup_encrypted", False)),
            "tls_enforced": bool(snap.configuration.get("tls_enforced", False)),
        }
        return snap

    def execute_safe_query(self, query: str, params: tuple[Any, ...] | None = None) -> QueryResult:
        return QueryResult(error=f"Safe query execution not yet implemented for {self.target.database_type}")

    def close(self) -> None:
        self._connected = False


class CassandraConnector(ExtensibleGenericConnector):
    engine_name = "cassandra"
    default_port = 9042


class DB2Connector(ExtensibleGenericConnector):
    engine_name = "db2"
    default_port = 50000


class AWSRDSConnector(ExtensibleGenericConnector):
    engine_name = "aws_rds"
    default_port = 5432


class AzureSQLConnector(ExtensibleGenericConnector):
    engine_name = "azure_sql"
    default_port = 1433


class GCPCloudSQLConnector(ExtensibleGenericConnector):
    engine_name = "gcp_cloud_sql"
    default_port = 5432
