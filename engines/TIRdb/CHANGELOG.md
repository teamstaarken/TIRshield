# Changelog — TIRdb

## [1.0.0] - 2026-12-23
### Added
- **Core Framework**: Canonical 20-field `Finding` schema, CVSS v3.1 calculator, `SafetyGuard` (read-only defaults, scope validation, rate limiting, lockout protection, emergency stop), PBKDF2+Fernet `EncryptedSecretVault`, `SecretRedactor`, and versioned SQLite storage (`schema_migrations`).
- **Database Connector Layer**: Dedicated engine-specific connectors and built-in pure-Python wire clients for MySQL, MariaDB, PostgreSQL, Microsoft SQL Server (TDS + SQL Browser), Oracle (TNS), MongoDB (BSON/OP_MSG), and SQLite, plus extensible adapters for Redis, Elasticsearch, Cassandra, IBM Db2, AWS RDS, Azure SQL, and GCP Cloud SQL.
- **13 Security Testing Modules (`M01`–`M13`)**: Full coverage of Discovery, Authentication, SQLi (9 categories with repeatability checks), NoSQLi, Privilege Escalation Graph Analysis, Stored Procedures & DB-to-OS, Encryption & Data Protection, Backup & Recovery, Audit Logging, Patch/CVE Intelligence (`Confirmed` vs `Potentially Affected`), Network Exposure, Application Integration, and Lateral Movement.
- **Offline & Online CVE Intelligence**: Local SQLite CVE/EOL database with SHA-256 checksummed offline bundle import/export and optional NVD API v2.0 online sync.
- **Compliance & Ecosystem Integration**: Configurable mapping across 8 standards (ISO/IEC 27001:2022, PCI DSS 4.0.1, CIS Benchmarks, OWASP, NIST CSF 2.0, NIST SP 800-53, GDPR, DPDP Act 2023) and JSON import/correlation for TIRtcp, TIRweb, TIRapi, and TIRcloud.
- **Reporting & Retesting**: PDF, interactive HTML, JSON, CSV, and Markdown generation across 10 specialized report types with Staarken/TIR branding, plus automated `tirdb retest` remediation verification.
- **Documentation & QA**: Complete End-User Operational Manual (25 sections), Developer/Architecture docs, and automated unit, protocol integration, false-positive/negative, performance, and self-security test suites.
