# TIRdb Integration Specification (TIR Ecosystem)

## 1. Design Principle
TIRdb operates **100% independently** with zero runtime or import dependencies on `TIRtcp`, `TIRweb`, `TIRapi`, or `TIRcloud`. Integration is achieved through a standardized JSON exchange and correlation layer (`tirdb/core/correlation.py`).

## 2. Ecosystem Mapping

| TIR Tool | Integrated Capability | Direction |
|---|---|---|
| **TIRtcp / TIRnet** | Discovered DB ports, network exposure, socket findings | `TIRtcp` JSON -> `tirdb integrate import --source tirtcp` |
| **TIRweb** | Web SQLi / NoSQLi / database error disclosures | `TIRweb` JSON -> `tirdb integrate import --source tirweb` |
| **TIRapi** | API-to-database authorization (BOLA/tenant) & injection | `TIRapi` JSON -> `tirdb integrate import --source tirapi` |
| **TIRcloud** | Cloud DB exposure (RDS, Azure SQL, Cloud SQL) | `TIRcloud` JSON -> `tirdb integrate import --source tircloud` |
| **TIRdb** | Canonical DB pentest bundle export for unified reporting | `tirdb export --format json` -> consumed by TIR suite |

## 3. Canonical JSON Bundle Schema
- `schema_version`: `"1.0.0"`
- `tool`: `"TIRdb"`
- `engagement`: Standardized engagement metadata (`ENG-YYYY-NNN` ID format)
- `discovered_databases`: Array of M1 asset records
- `findings`: Array of 20-field findings (`TIRDB-NNN`) with `fingerprint`, `severity`, `cvss_score`, `cwe`, `validation_status`, `retest_status`, and `compliance_refs`
- `evidence_metadata`: SHA-256 checksummed evidence manifest
