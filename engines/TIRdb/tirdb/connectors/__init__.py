"""Database Connector Registry and Factory."""

from __future__ import annotations

from typing import Any

from ..core.models import SafetyOptions, TargetAsset
from ..core.safety import SafetyGuard
from .base import DatabaseConnector
from .cloud_extensible import (
    AWSRDSConnector,
    AzureSQLConnector,
    CassandraConnector,
    DB2Connector,
    ElasticsearchConnector,
    GCPCloudSQLConnector,
    RedisConnector,
)
from .mongodb import MongoDBConnector
from .mssql import MSSQLConnector
from .mysql import MariaDBConnector, MySQLConnector
from .oracle import OracleConnector
from .postgresql import PostgreSQLConnector
from .sqlite import SQLiteConnector

CONNECTOR_REGISTRY: dict[str, type[DatabaseConnector]] = {
    "mysql": MySQLConnector,
    "mariadb": MariaDBConnector,
    "postgresql": PostgreSQLConnector,
    "postgres": PostgreSQLConnector,
    "mssql": MSSQLConnector,
    "sqlserver": MSSQLConnector,
    "oracle": OracleConnector,
    "mongodb": MongoDBConnector,
    "mongo": MongoDBConnector,
    "sqlite": SQLiteConnector,
    "sqlite3": SQLiteConnector,
    "redis": RedisConnector,
    "elasticsearch": ElasticsearchConnector,
    "opensearch": ElasticsearchConnector,
    "cassandra": CassandraConnector,
    "db2": DB2Connector,
    "aws_rds": AWSRDSConnector,
    "azure_sql": AzureSQLConnector,
    "gcp_cloud_sql": GCPCloudSQLConnector,
}


def register_connector(name: str, cls: type[DatabaseConnector]) -> None:
    """Register a custom or third-party database connector plugin without modifying core code."""
    CONNECTOR_REGISTRY[name.strip().lower()] = cls


def get_connector(
    target: TargetAsset,
    credentials: dict[str, Any] | None = None,
    safety_guard: SafetyGuard | None = None,
    safety_options: SafetyOptions | None = None,
) -> DatabaseConnector:
    engine_key = target.database_type.strip().lower()
    cls = CONNECTOR_REGISTRY.get(engine_key)
    if cls is None:
        raise ValueError(
            f"Unsupported database engine '{target.database_type}'. "
            f"Supported: {', '.join(sorted(set(CONNECTOR_REGISTRY.keys())))}"
        )
    return cls(
        target=target,
        credentials=credentials,
        safety_guard=safety_guard,
        safety_options=safety_options,
    )


def list_supported_databases() -> list[dict[str, Any]]:
    """Return structured metadata for all supported initial and extensible database platforms."""
    return [
        {"engine": "mysql", "tier": "Initial", "default_port": 3306, "coverage": "Auth, privileges, SQLi, config, encryption, UDFs"},
        {"engine": "mariadb", "tier": "Initial", "default_port": 3306, "coverage": "Auth, privileges, config, vulnerabilities"},
        {"engine": "postgresql", "tier": "Initial", "default_port": 5432, "coverage": "Roles, permissions, extensions, SQLi, config, FDW"},
        {"engine": "mssql", "tier": "Initial", "default_port": 1433, "coverage": "SQL/Windows auth, permissions, xp_cmdshell, CLR, linked servers"},
        {"engine": "oracle", "tier": "Initial", "default_port": 1521, "coverage": "TNS listener, roles, privileges, PL/SQL, DB links, security controls"},
        {"engine": "mongodb", "tier": "Initial", "default_port": 27017, "coverage": "NoSQL injection, auth, roles, JS/BSON, exposed instances"},
        {"engine": "sqlite", "tier": "Initial", "default_port": 0, "coverage": "File permissions, exposure, app integration, encryption checks"},
        {"engine": "redis", "tier": "Extensible (2.2)", "default_port": 6379, "coverage": "RESP unauth access, AUTH/ACL, TLS inspection"},
        {"engine": "db2", "tier": "Extensible (2.2)", "default_port": 50000, "coverage": "Port discovery, TLS, config evidence"},
        {"engine": "cassandra", "tier": "Extensible (2.2)", "default_port": 9042, "coverage": "Port discovery, TLS, config evidence"},
        {"engine": "elasticsearch", "tier": "Extensible (2.2)", "default_port": 9200, "coverage": "REST access-control & cluster exposure"},
        {"engine": "aws_rds", "tier": "Cloud (2.2)", "default_port": 5432, "coverage": "Cloud scope validation, encryption, backup, exposure"},
        {"engine": "azure_sql", "tier": "Cloud (2.2)", "default_port": 1433, "coverage": "Cloud scope validation, firewall, TLS, TDE"},
        {"engine": "gcp_cloud_sql", "tier": "Cloud (2.2)", "default_port": 5432, "coverage": "Cloud scope validation, authorized networks, SSL/backup"},
    ]


__all__ = [
    "CONNECTOR_REGISTRY",
    "DatabaseConnector",
    "get_connector",
    "list_supported_databases",
    "register_connector",
]
