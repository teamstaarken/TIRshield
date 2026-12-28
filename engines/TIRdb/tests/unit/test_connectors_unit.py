"""Unit tests for all database connectors, timeouts, invalid inputs, and white-box config parsers."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from tirdb.connectors import get_connector, list_supported_databases, register_connector
from tirdb.connectors.base import DatabaseConnector
from tirdb.connectors.cloud_extensible import CloudScopeValidator
from tirdb.core.models import SafetyOptions, TargetAsset


def test_list_supported_databases_and_invalid_engine() -> None:
    dbs = list_supported_databases()
    names = {d["engine"] for d in dbs}
    for req in ("mysql", "mariadb", "postgresql", "mssql", "oracle", "mongodb", "sqlite"):
        assert req in names
    for ext in ("redis", "db2", "cassandra", "elasticsearch", "aws_rds", "azure_sql", "gcp_cloud_sql"):
        assert ext in names

    with pytest.raises(ValueError, match="Unsupported database engine"):
        get_connector(TargetAsset(engagement_id="E1", host="127.0.0.1", database_type="nonexistent_db"))


def test_connector_connection_refused_and_timeout_handling() -> None:
    # Closed port handling should never crash the runner
    for engine, port in (("mysql", 65431), ("postgresql", 65432), ("mssql", 65433), ("oracle", 65434), ("mongodb", 65435)):
        conn = get_connector(
            TargetAsset(engagement_id="E1", host="127.0.0.1", port=port, database_type=engine),
            safety_options=SafetyOptions(connect_timeout_sec=0.3),
        )
        ok, msg = conn.validate_connection()
        assert not ok
        assert msg
        snap = conn.collect_configuration()
        assert snap.engine == engine
        conn.close()


def test_sqlite_connector_permissions_triggers_and_sensitive_columns(tmp_path: Path) -> None:
    db_file = tmp_path / "app_test.sqlite"
    with sqlite3.connect(db_file) as c:
        c.execute("CREATE TABLE accounts (id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT, ssn TEXT)")
        c.execute("CREATE TRIGGER trg_bad AFTER INSERT ON accounts BEGIN SELECT load_extension('evil'); END;")
        c.commit()

    tgt = TargetAsset(engagement_id="E1", host="localhost", database_type="sqlite", sqlite_path=str(db_file))
    conn = get_connector(tgt)
    ok, _ = conn.validate_connection()
    assert ok
    snap = conn.collect_configuration()
    assert snap.configuration["plaintext_header"] is True
    assert any(col["column"] == "password_hash" for col in snap.sensitive_columns)
    assert any(p["kind"] == "trigger" and p["name"] == "trg_bad" for p in snap.procedures_and_extensions)

    # Read-only safe query works while destructive SQL is rejected
    q_ok = conn.execute_safe_query("SELECT COUNT(*) FROM accounts")
    assert not q_ok.error and q_ok.rows == [(0,)]
    q_blocked = conn.execute_safe_query("DROP TABLE accounts")
    assert "Blocked destructive SQL" in q_blocked.error
    conn.close()


def test_whitebox_config_parsers_for_mysql_pg_oracle_mongo(tmp_path: Path) -> None:
    my_cnf = tmp_path / "my.cnf"
    my_cnf.write_text("[mysqld]\nbind-address = 0.0.0.0\nlocal_infile = ON\n", encoding="utf-8")
    mysql_snap = get_connector(
        TargetAsset(engagement_id="E1", host="config-only", database_type="mysql", config_files=[str(my_cnf)])
    ).collect_configuration()
    assert mysql_snap.configuration["bind_address"] == "0.0.0.0"
    assert mysql_snap.configuration["local_infile"] == "ON"

    pg_hba = tmp_path / "pg_hba.conf"
    pg_hba.write_text("host all all 0.0.0.0/0 md5\n", encoding="utf-8")
    pg_snap = get_connector(
        TargetAsset(engagement_id="E1", host="config-only", database_type="postgresql", config_files=[str(pg_hba)])
    ).collect_configuration()
    assert pg_snap.configuration["pg_hba_rules"][0]["method"] == "md5"

    listener = tmp_path / "listener.ora"
    listener.write_text("ADMIN_RESTRICTIONS_LISTENER = OFF\n", encoding="utf-8")
    ora_snap = get_connector(
        TargetAsset(engagement_id="E1", host="config-only", database_type="oracle", config_files=[str(listener)])
    ).collect_configuration()
    assert ora_snap.configuration["ADMIN_RESTRICTIONS_LISTENER"] == "OFF"

    mongod = tmp_path / "mongod.conf"
    mongod.write_text("net:\n  bindIp: 0.0.0.0\nsecurity:\n  authorization: disabled\n", encoding="utf-8")
    m_snap = get_connector(
        TargetAsset(engagement_id="E1", host="config-only", database_type="mongodb", config_files=[str(mongod)])
    ).collect_configuration()
    assert m_snap.configuration["authorization"] == "disabled"


def test_cloud_scope_validation_and_extensible_registry() -> None:
    ok, _ = CloudScopeValidator.validate({"provider": "aws", "account_id": "123456789012", "cloud_permission_verified": False})
    assert not ok
    ok2, _ = CloudScopeValidator.validate({"provider": "aws", "account_id": "123456789012", "cloud_permission_verified": True})
    assert ok2

    class CustomDB(DatabaseConnector):
        engine_name = "custom"
        def validate_connection(self): return True, "ok"
        def identify_engine_and_version(self): return "custom", "1.0", "custom 1.0"
        def identify_authentication_methods(self): return None
        def inspect_tls(self): return None
        def attempt_login(self, u, p): return False, "n/a"
        def enumerate_permissions(self): return {}
        def collect_configuration(self): return None
        def execute_safe_query(self, q, p=None): return None
        def close(self): pass

    register_connector("custom_test_engine", CustomDB)
    assert isinstance(get_connector(TargetAsset(engagement_id="E1", host="localhost", database_type="custom_test_engine")), CustomDB)
