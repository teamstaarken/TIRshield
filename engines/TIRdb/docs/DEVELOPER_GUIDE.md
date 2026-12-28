# TIRdb Developer Guide

## 1. Repository Layout
- `tirdb/core/`: Models (`models.py`), CVSS v3.1 (`cvss.py`), Safety (`safety.py`), Encrypted Vault & Redactor (`secrets.py`), SQLite Storage (`storage.py`), Compliance Mapper (`compliance.py`), Correlation (`correlation.py`).
- `tirdb/connectors/`: `DatabaseConnector` ABC (`base.py`), pure-Python wire clients (`wire/`), config parsers (`config_parsers.py`), and per-engine connectors (`mysql.py`, `postgresql.py`, `mssql.py`, `oracle.py`, `mongodb.py`, `sqlite.py`, `cloud_extensible.py`).
- `tirdb/discovery/`: Async/concurrent multi-input target parser and protocol-aware database port scanner (`scanner.py`).
- `tirdb/intel/`: CVE & EOL manager with SHA-256 checksummed offline bundles (`cve_manager.py`).
- `tirdb/modules/`: Modular security testing modules `m01_discovery.py` through `m13_lateral_movement.py`.
- `tirdb/engine/`: `AssessmentOrchestrator` (`orchestrator.py`) and `RetestEngine` (`retest.py`).
- `tirdb/reporting/`: Staarken/TIR branding (`branding.py`), Jinja2 HTML/Markdown templates (`templates/`), and multi-format `ReportGenerator` (`generator.py`).
- `tirdb/data/`: Version-controlled YAML payload catalogs (`payloads/`), default rules, compliance map, and offline CVE bundle (`rules/`).

## 2. Adding a New Database Connector
1. Subclass `DatabaseConnector` in `tirdb/connectors/`.
2. Implement `validate_connection`, `identify_engine_and_version`, `identify_authentication_methods`, `inspect_tls`, `attempt_login`, `enumerate_permissions`, `collect_configuration`, `execute_safe_query`, and `close`.
3. Register the connector via `register_connector("<engine>", YourConnector)` or add it to `CONNECTOR_REGISTRY` in `tirdb/connectors/__init__.py`.

## 3. Adding or Updating Rules, Payloads & Compliance
- **Payloads**: Add non-destructive engine-specific entries to `tirdb/data/payloads/sqli_payloads.yaml` or `nosqli_payloads.yaml`. Ensure payloads pass `PayloadSafetyValidator`.
- **Compliance**: Update `tirdb/data/rules/compliance_map.yaml` to map new module checks to ISO/IEC 27001:2022, PCI DSS 4.0.1, CIS, OWASP, NIST CSF 2.0, NIST SP 800-53, GDPR, and DPDP Act 2023 controls.

## 4. Running Tests
```powershell
pytest tests/ -v
```
