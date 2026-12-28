# TIRdb — Database Security Assessment & Penetration Testing Tool

**TIRdb** is an enterprise-grade, modular database security assessment and penetration testing framework within the **Staarken / TIR Security Assessment Ecosystem**.

Unlike basic port scanners or version-only vulnerability checkers, TIRdb performs **protocol-native wire inspection**, **authenticated & unauthenticated deep security assessment**, **safe non-destructive SQL/NoSQL injection validation**, **privilege escalation path graphing**, **TLS/encryption-at-rest evaluation**, **backup/audit log auditing**, **offline & online CVE intelligence correlation**, and **client-ready multi-format reporting**.

## Supported Database Platforms
- **Initial Production Support**: MySQL, MariaDB, PostgreSQL, Microsoft SQL Server (MSSQL), Oracle Database, MongoDB, SQLite
- **Extensible & Cloud Architecture**: Redis, IBM Db2, Cassandra, Elasticsearch / OpenSearch, Amazon RDS, Azure SQL Database, Google Cloud SQL

## Key Capabilities
- **Per-Database Protocol-Native Engines & 13 Security Modules (`M01`–`M13`)**: Dedicated wire protocol validation (handshake, capabilities, auth downgrade, error disclosure, structural fingerprinting), Authentication & Access Security, SQL Injection Validation Engine (confidence scoring, WAF detection, statistical timing, Database-level vs Application-level separation), NoSQL Security, Attack-Path Privilege Graph (Confirmed vs Theoretical chains & minimum cut remediation), Encryption Coverage Matrix, Deep Backup Inspection, 10-Control Audit/Monitoring Scorecard, and 5-State CVE Intelligence (CVSS 3.1/4.0, CISA KEV, EPSS).
- **Encrypted Credential Vault (v2) & Safe CLI**: Per-vault salt with configurable PBKDF2-HMAC-SHA256 (`310,000` rounds), key rotation (`tirdb vault rotate-key`), offline recovery keys (`export-recovery`/`recover`), brute-force backoff, TTL credential memory wiping, optional OS keyring adapter, and safe `--password-stdin` / `--password-file` ingestion.
- **100% Online & Offline Operation**: Pure-Python protocol clients and Ed25519 + SHA-256 cryptographically signed offline CVE/KEV/EPSS bundles with update audit history (`tirdb intel history`).
- **Reporting & Compliance**: PDF, interactive HTML, JSON, CSV, and Markdown across 10 specialized report templates with Staarken/TIR branding and configurable compliance mapping (ISO/IEC 27001:2022, PCI DSS 4.0.1, CIS Benchmarks, OWASP, NIST CSF 2.0, NIST SP 800-53, GDPR, DPDP Act 2023).

## Quick Start

```powershell
# 1. Install
pip install --no-build-isolation --no-deps -e .

# 2. Verify environment
tirdb doctor
tirdb database list

# 3. Discover databases
tirdb discover --target 127.0.0.1 --ports 3306,5432,27017

# 4. Run an assessment
tirdb assess --target path/to/app.sqlite --database sqlite --engagement-id ENG-2026-001

# 5. Generate PDF, HTML, JSON, CSV, Markdown, or SARIF reports
tirdb report generate --engagement-id ENG-2026-001 --format pdf,html,json --output-dir ./reports

# 6. Attach screenshot evidence, inspect CycloneDX SBOM, or launch local Web Dashboard
tirdb evidence attach-screenshot --engagement-id ENG-2026-001 --finding-id TIRDB-001 --file ./poc.png
tirdb sbom --output ./reports/tirdb_sbom.cdx.json
tirdb ui --port 8765
```

## Documentation
- [End-User Operational Manual (25-Step Guide)](docs/END_USER_OPERATIONAL_MANUAL.md)
- [Installation & Troubleshooting Guide](docs/INSTALLATION_AND_TROUBLESHOOTING.md)
- [Architecture Overview](docs/ARCHITECTURE.md)
- [Developer Guide](docs/DEVELOPER_GUIDE.md)
- [TIR Ecosystem Integration Specification](docs/INTEGRATION_SPEC.md)
- [Self-Security Review](docs/SECURITY_REVIEW.md)
