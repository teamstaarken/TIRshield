# TIRdb End-User Operational Manual

**Product:** TIRdb — Database Security Assessment & Penetration Testing Tool  
**Suite:** Staarken / TIR Security Assessment Ecosystem  
**Audience:** Security Analysts, Penetration Testers, and Database Security Auditors  

---

## 1. TIRdb Introduction and Capabilities
TIRdb is an enterprise database penetration testing framework built to assess relational, NoSQL, embedded, and cloud-managed databases across authorized engagements. It supports unauthenticated (black-box), low-privilege authenticated (grey-box), and administrative/configuration-assisted (white-box) testing across 13 specialized security modules (`M01`–`M13`) covering discovery, authentication, SQL injection, NoSQL injection, privilege escalation, stored procedures & DB-to-OS security, encryption, backups, audit logging, CVE/patch intelligence, network exposure, application integration, and lateral movement.

## 2. System Requirements
- **OS:** Windows 10/11/Server, Linux (Ubuntu 22.04+, Debian, RHEL/Rocky), or macOS
- **Python:** Python 3.11 or newer
- **Disk / RAM:** 512 MB+ RAM, 150 MB+ disk space (plus storage for evidence artifacts and reports)
- **Network:** Optional internet access for online NVD CVE syncing; all assessment, discovery, local CVE evaluation, and reporting features work 100% offline.

## 3. Installation on Windows
1. Open **PowerShell** in the `TIRdb` project folder.
2. Create or activate your Python environment (`python -m venv .venv; .\.venv\Scripts\Activate.ps1`).
3. Install TIRdb:
   ```powershell
   pip install --no-build-isolation --no-deps -e .
   ```
4. Verify the executable is available:
   ```powershell
   tirdb --version
   ```

## 4. Installation on Linux
1. Open a terminal in the `TIRdb` directory.
2. Create and activate a virtual environment:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```
3. Install TIRdb and optional WeasyPrint PDF libraries:
   ```bash
   pip install --no-build-isolation --no-deps -e .
   ```
4. Verify installation: `tirdb --version`.

## 5. Environment Setup
Configure optional storage overrides when isolating client engagements:
- `TIRDB_DB_PATH`: Path to the local SQLite database (defaults to `~/.tirdb/tirdb.db`).
- `TIRDB_VAULT_DIR`: Path to the encrypted credential vault (defaults to `~/.tirdb/vault`).
- `TIRDB_VAULT_PASSPHRASE`: Optional passphrase protecting encrypted credentials.

## 6. Dependency Installation
Core dependencies (`pydantic`, `typer`, `rich`, `PyYAML`, `Jinja2`, `cryptography`, `httpx`, `weasyprint`, `reportlab`) are installed automatically via `requirements.txt` / `pyproject.toml`. Built-in pure-Python protocol engines handle MySQL, MariaDB, PostgreSQL, MSSQL TDS, Oracle TNS, MongoDB BSON, SQLite, Redis, and Elasticsearch without external C drivers. For MSSQL Windows/SQL active queries or Oracle thin/thick SQL execution, install optional drivers:
```bash
pip install -e ".[drivers]"
```

## 7. Running Environment Diagnostics
Before starting an engagement, verify all subsystems:
```bash
tirdb doctor
```
Review the table confirming Python runtime, SQLite schema version, Encrypted Secret Vault, Offline CVE Intelligence count, built-in wire connectors, and PDF generators.

## 8. Database Target Identification
List supported engines and coverage:
```bash
tirdb database list
```
Run authorized discovery across an IP, hostname, CIDR, host:port, or TXT/CSV target list:
```bash
tirdb discover --target 192.168.1.0/24 --ports 3306,5432,1433,1521,27017 --engagement-id ENG-2026-001
```
Each discovered service reports Target IP/Host, Database Type, Version, Port, Service Status, Exposure (`Internal`/`External`), Authentication (`Required`/`Not required`/`Unknown`), and Risk.

## 9. Creating an Engagement
Create a formal engagement defining scope, assessment type (`black-box`, `grey-box`, `white-box`), and authorization:
```bash
tirdb engagement create \
  --engagement-id ENG-2026-001 \
  --client "Acme Financial" \
  --project "Core Banking DB Pentest" \
  --tester "Lead Assessor" \
  --targets "192.168.1.10,192.168.1.0/24" \
  --assessment-type grey-box \
  --confirm-authorized
```
List or inspect engagements:
```bash
tirdb engagement list
tirdb engagement show --engagement-id ENG-2026-001
```

## 10. Adding Database Targets
Targets can be supplied via `--target` (single IP, hostname, host:port, CIDR, TXT/CSV list, or SQLite file path), `--config-file` (approved `my.cnf`, `postgresql.conf`, `pg_hba.conf`, `mongod.conf`, `sqlnet.ora`), `--app-endpoint` (approved web/API URL), `--source-path`, `--backup-path`, and `--log-path`.

## 11. Configuring Credentials & Vault Security
Never pass passwords directly on the CLI (`--password`), as process listings expose arguments. Store credentials via prompt or pass `--password-stdin` / `--password-file`:
```bash
tirdb engagement set-credential --engagement-id ENG-2026-001 --secret-ref pg-audit --username audit_ro
# Or pipe password securely during single run:
echo "$DB_PASS" | tirdb assess --target 192.168.1.10 --database postgresql --profile authenticated --username audit_ro --password-stdin
```
Vault maintenance commands:
- Rotate vault master passphrase & fresh per-vault salt: `tirdb vault rotate-key`
- Export offline break-glass recovery key: `tirdb vault export-recovery`
- Recover vault access with recovery key: `tirdb vault recover`
- Optional isolated in-memory backup schema restoration audit: add `--allow-isolated-restore` during `tirdb assess`.

## 12. Running Unauthenticated Testing
Run external/black-box assessment without database credentials:
```bash
tirdb assess --target 192.168.1.10 --database postgresql --profile unauthenticated --engagement-id ENG-2026-001
```
Unauthenticated runs inspect exposed ports, wire banners, authentication enforcement, TLS ciphers/certificates, and externally detectable weaknesses.

## 13. Running Authenticated Testing
Run low-privilege (`grey-box`) or administrative (`white-box`) internal assessments using vault credentials:
```bash
tirdb assess \
  --target 192.168.1.10 \
  --database postgresql \
  --profile authenticated \
  --secret-ref pg-audit \
  --engagement-id ENG-2026-001
```

## 14. Running Individual Assessment Modules
Execute specific modules using `--modules`:
```bash
tirdb assess \
  --target 192.168.1.10 \
  --database mssql \
  --modules authentication,privileges,encryption \
  --engagement-id ENG-2026-001
```
Valid module names: `discovery`, `authentication`, `sqli`, `nosqli`, `privileges`, `procedures`, `encryption`, `backup`, `audit`, `cve`, `network`, `app_integration`, `lateral_movement` (or `M01`–`M13`).

## 15. Running Complete Assessments
Run all 13 modules (`--modules all`) and auto-generate client reports in one command:
```bash
tirdb assess \
  --target 192.168.1.10 \
  --database mysql \
  --engagement-id ENG-2026-001 \
  --modules all \
  --report-format pdf,html,json \
  --output-dir ./reports
```
To halt a running engagement immediately, invoke:
```bash
tirdb engagement stop --engagement-id ENG-2026-001
```
To resume an interrupted run from its last completed module checkpoint, pass `--resume`.

## 16. Reading Findings
List recorded findings for an engagement:
```bash
tirdb finding list --engagement-id ENG-2026-001
```
Every finding includes its unique `TIRDB-NNN` ID, Title, Severity, CVSS v3.1 score/vector, CWE, Database Type/Version, Host/Port/DB Name, Affected Component, Description, Impact, Redacted Evidence, Reproduction Steps, Safe PoC, Root Cause, Remediation, References, Validation Status (`Confirmed` / `Suspected` / `Potentially Affected`), and Retest Status.

## 17. Locating Evidence
Every finding links to a SHA-256 checksummed artifact inside the engagement evidence directory (by default `~/.tirdb/evidence/<engagement_id>/` or your configured `--evidence-dir`). Execution audit events are stored in `audit_log.jsonl` inside the same directory.

## 18. Generating Reports
Generate complete or specialized reports (`executive`, `technical`, `inventory`, `authentication`, `privilege_escalation`, `encryption_backup`, `cve_patch`, `compliance`, `remediation`, `retest`):
```bash
tirdb report generate \
  --engagement-id ENG-2026-001 \
  --format pdf,html,json,csv,md \
  --type complete \
  --output-dir ./reports
```
Use `--org "Your Organization"` and `--logo /path/to/logo.png` to customize branding.

## 19. Understanding Severity Levels
- **Critical (CVSS 9.0–10.0):** Immediate unauthenticated compromise, RCE, or full database takeover.
- **High (CVSS 7.0–8.9):** Authenticated privilege escalation, exploitable SQL/NoSQL injection, plaintext sensitive storage/backups, or EOL engines.
- **Medium (CVSS 4.0–6.9):** Weak TLS configuration, excessive non-admin grants, missing audit logging, or potential CVEs requiring verification.
- **Low (CVSS 0.1–3.9):** Informational exposure, minor hardening deviations, or non-standard port usage.
- **Informational (CVSS 0.0):** Observations and compliance-supporting notes.

## 20. Retesting Vulnerabilities
After remediation, verify fixes cleanly:
```bash
tirdb retest --engagement-id ENG-2026-001 --finding-id TIRDB-001
```
TIRdb automatically re-runs the finding's originating module and updates status to `Fixed`, `Partially Fixed`, or `Open` with a timestamped retest record. To manually mark risk acceptance:
```bash
tirdb finding update --engagement-id ENG-2026-001 --finding-id TIRDB-002 --status "Risk Accepted" --notes "Approved by CISO"
```

## 21. Exporting and Importing Results
Export a standardized TIR JSON bundle:
```bash
tirdb export --engagement-id ENG-2026-001 --format json --output ./reports/eng_export.json
```
Import and correlate findings from sibling TIR tools (`tirtcp`, `tirweb`, `tirapi`, `tircloud`, `tirdb`):
```bash
tirdb integrate import --engagement-id ENG-2026-001 --source tirweb --file ./tirweb_report.json
```

## 22. Offline Assessment
TIRdb operates identically without internet connectivity. Discovery, all protocol connectors, local SQLite storage, encrypted vault, offline CVE/EOL evaluation (`tirdb cve check`), and PDF/HTML/JSON/CSV/Markdown report generation require no external network access.

## 23. Updating Vulnerability Intelligence
- **Online NVD sync:** `tirdb intel update --keyword postgresql`
- **Online CISA KEV & EPSS sync:** `tirdb intel sync-kev-epss`
- **Offline export (Ed25519 + SHA-256 signed):** `tirdb intel export --output cve_bundle_signed.json`
- **Offline import (verifies SHA-256 & Ed25519 signature):** `tirdb intel import --file cve_bundle_signed.json`
- **View update history & stats:** `tirdb intel history` and `tirdb intel stats`

## 24. Troubleshooting
- Verify environment readiness with `tirdb doctor`.
- If a module reports `Skipped`, check `Skip Explanation` in the CLI panel (for example, `M03` requires `--app-endpoint`, `M08` requires `--backup-path`, and `M05` requires authenticated catalog privileges).
- Check `~/.tirdb/evidence/<engagement_id>/audit_log.jsonl` for timestamped execution and error traces.

## 25. Common Error Resolution
- **`ScopeViolationError`:** Target is outside `authorized_targets`. Verify the IP/CIDR/URL on `tirdb engagement show --engagement-id ...`.
- **`AuthorizationError`:** Pass `--confirm-authorized` alongside `--allow-spray` or `--allow-intrusive` after verifying signed client approval.
- **`EmergencyStopError`:** Clear stale `.emergency_stop` files or avoid sending stop signals unless halting a run intentionally.
- **Offline bundle integrity error:** Re-export the bundle with `tirdb intel export` to regenerate a valid SHA-256 manifest.
