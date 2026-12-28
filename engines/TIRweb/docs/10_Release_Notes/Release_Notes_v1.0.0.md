# TIRweb Version 1.0.0 — Official Production Release Notes

**Product:** TIRweb — Unified Web Application & API Security Assessment Platform  
**Version:** `1.0.0`  
**Release Type:** `Production`  
**Git Tag:** `v1.0.0`  
**Release Date:** December 2026

---

## 1. Release Highlights

`TIRweb 1.0.0` establishes the first official, consolidated production release unifying Web Application Security Assessment (OWASP WSTG v4.2, Indian DPDP Rules 2025, CERT-In, RBI) and API Security Assessment (integrated TIRapi engine covering REST, OpenAPI/Swagger, GraphQL, gRPC, WebSocket, Multi-Role Authorization, Controlled Workflows, and Enterprise Persistence).

### New & Consolidated Capabilities in v1.0.0
- **Centralized Version Identity:** `VERSION`, `tirweb/__init__.py`, CLI `--version`/`version`, HTML/PDF report cover headers, SARIF driver metadata, `/api/health`, and Dashboard header consistently report `TIRweb v1.0.0 (Production)`.
- **Security Hardening:** Added checklist path-traversal restriction inside `rules/` (`400`), 10 MiB request cap (`413`), HTTP security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Cache-Control: no-store`), and automated static self-security verification (`scripts/verification/verify_release.py`).
- **Database Operations (`tirweb db`):** Built-in SQLite table telemetry (`--stats`), verified hot backups (`--backup` with `PRAGMA integrity_check`), and verified restore (`--restore`).
- **Usability Enhancements:** Added `tirweb init-config` (scaffold starter YAMLs), `--save-profile` / `--load-profile` + `tirweb profile` (reusable scan presets under `~/.tirweb/profiles/`), `tirweb user --list`, Dashboard `Application/Target` filter (`fltApp`), and optional report `business_impact` / `retest_status` / Methodology & Limitations sections.
- **Complete End-User Documentation Package:** Offline HTML/PDF/Markdown End-User Operational Manual (`docs/01_User_Manual/`), Installation Guide, 5-Minute Quick Start Guide (PDF/HTML), Complete Command Reference, Troubleshooting Guide (HTML/PDF), File Consolidation Register, Master Feature Traceability Matrix, Sample Assessments (`samples/outputs/`), and Analyst Execution Checklist Workbook (`.xlsx`).

---

## 2. Supported Environments & Dependencies

- **Operating Systems:** Windows 10/11 (x64), Linux (Ubuntu 22.04+ / Debian 12+ / RHEL 9+), macOS 13+, and Docker (`Dockerfile`).
- **Python:** Python `>= 3.11` (verified cleanly on Python `3.14.7` and Docker Python `3.12`).
- **Core Python Dependencies:** `typer>=0.12.3`, `rich>=13.7.1`, `httpx[http2]>=0.27.2`, `pydantic>=2.9.2`, `pyyaml>=6.0.2`, `jinja2>=3.1.4`, `cryptography>=43.0.1`, `pyjwt>=2.9.0`, `websockets>=13.0`, `weasyprint>=62.3` (optional native PDF).
- **Optional External Tools:** `nuclei`, `trivy`, `testssl.sh`.

---

## 3. Known Limitations (Documented for Transparency)

1. **Proxy Interception:** TIRweb supports routing all traffic through external intercepting proxies (`--proxy http://127.0.0.1:8080`) and importing captured HAR files (`--har`), but does not embed a standalone TLS MITM listener daemon.
2. **Client-Side JavaScript SPA Crawling:** Uses HTTPx endpoint discovery, static JS bundle route extraction, and OpenAPI/GraphQL/HAR ingestion rather than a headless Playwright/Chromium crawler.
3. **gRPC Binary Transport:** HTTP/2 reflection, cleartext/TLS metadata auth, and `.proto` contract checks run natively via `httpx[http2]`; full compiled protobuf wire-level fuzzing depends on external service stubs.
4. **Database Engine:** Enterprise persistence uses embedded single-file SQLite 3 with WAL & verified hot backup/restore (`tirweb db`); multi-writer PostgreSQL adapter is planned for post-v1.0.
5. **External Benchmark Targets:** Live multi-target Docker benchmark runs (crAPI/WebGoat) require container runtime execution outside unit/integration CI; cassette and recorded golden snapshots (`tests/golden/testfire_golden.html`) are verified in CI.

---

## 4. Verification Summary

- **Automated Test Suite:** 103 pytest cases passing across Web probes, API authz/discovery, Protocols, Workflows, Platform DB/RBAC, Golden Snapshot regression, and v1.0.0 release security checks (`ruff` 0 issues, `mypy` 0 errors).
- **Checksums:** Published in `docs/10_Release_Notes/SHA256SUMS.txt`.
