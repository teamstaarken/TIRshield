# TIRdb Architecture Documentation

## 1. Architectural Overview
TIRdb is structured as an independently installable, modular penetration testing platform:

```text
+-----------------------------------------------------------------------+
|                       TIRdb CLI (Typer + Rich)                        |
|   doctor | discover | engagement | assess | cve | report | retest     |
+-----------------------------------+-----------------------------------+
                                    |
+-----------------------------------v-----------------------------------+
|                   Assessment Orchestration Engine                     |
|  10-Step Lifecycle • SafetyGuard • Checkpoint/Resume • RetestEngine   |
+------+--------------------+--------------------+----------------------+
       |                    |                    |
+------v------+     +-------v-------+    +-------v-------+
| Discovery   |     | Security      |    | CVE Intel &   |
| Scanner     |     | Modules M1-13 |    | Compliance    |
+------+------+     +-------+-------+    +-------+-------+
       |                    |                    |
+------v--------------------v--------------------v----------------------+
|              Engine-Specific Database Connector Layer                 |
|  MySQL | MariaDB | PostgreSQL | MSSQL | Oracle | MongoDB | SQLite     |
|  Extensible: Redis, Db2, Cassandra, Elasticsearch, RDS/Azure/GCP SQL  |
+------+---------------------------------------------------------+------+
       |                                                         |
+------v-------------------+                       +-------------v------+
| Versioned SQLite Storage |                       | Encrypted Vault    |
| (Zero plaintext secrets) |                       | (PBKDF2 + Fernet)  |
+--------------------------+                       +--------------------+
```

## 2. Core Architectural Guarantees
1. **Engine-Specific Connectors First**: Each supported database implements `DatabaseConnector` (`tirdb/connectors/base.py`) tailored to its own security model (`mysql.user`, `pg_roles` / `pg_hba.conf`, MSSQL `sys.configurations` / TDS Pre-Login, Oracle TNS / `sqlnet.ora`, MongoDB BSON `OP_MSG` / `mongod.conf`, SQLite ACL/cipher pragmas).
2. **Independent Operation**: TIRdb requires zero runtime dependency on TIRtcp, TIRweb, TIRapi, or TIRcloud while supporting bidirectional JSON correlation.
3. **Offline-First Design**: Pure-Python protocol clients and the embedded CVE/EOL bundle execute locally without internet connectivity.
4. **Safety by Default**: `SafetyGuard` enforces scope boundaries, read-only SQL/NoSQL validation, lockout thresholds, rate caps, and emergency-stop signals across all modules.
5. **Credential Isolation**: Secrets are encrypted separately in `~/.tirdb/vault/` and scrubbed by `SecretRedactor` before writing SQLite rows, JSONL audit logs, evidence artifacts, or reports.
