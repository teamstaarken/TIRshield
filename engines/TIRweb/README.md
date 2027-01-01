# TIRweb — Unified Web Application & API Security Assessment Platform

**Official Release:** `TIRweb Version 1.0.0 (Production)` · **Tag:** `v1.0.0`

**TIRweb** is a unified, compliance-first Web Application & API Security Assessment Platform integrating classic OWASP WSTG v4.2 web scanning with full-spectrum API security testing (REST, OpenAPI/Swagger, GraphQL, gRPC, WebSocket, Multi-Identity Authorization, Stateful Business Logic Workflows, and Persistent Platform Management). Every technical finding automatically maps to Indian regulatory mandates (**DPDP Act 2023 & DPDP Rules 2025**, **CERT-In Directions**, **RBI Guidelines**) alongside global standards (**OWASP WSTG v4.2** and **OWASP API Security Top 10 2023**).

---

## Key Capabilities (`v1.0.0 Production`)

- **Web & Transport Security:** 24+ native async HTTPx probes (TLS/HSTS, CSP, Cookie flags, CORS, Error/Stack-Trace leakage, CSRF, SRI, HPP, Open Redirect, Path Confusion, IDOR) plus optional external `nuclei`, `trivy`, and `testssl.sh` orchestration.
- **API Discovery & Contract Ingestion:** Aggregated `tirweb discover` across OpenAPI 3.x, Swagger 2.0, GraphQL SDL/introspection, gRPC `.proto`, HAR captures, and static JS routes.
- **Authorization & Auth Engines:** Multi-role BOLA/IDOR matrix (`user_alice`, `user_bob`, `manager`, `admin`), BFLA, Tenant Isolation, BOPLA/Mass-Assignment, JWT/OIDC testing (`alg:none`, symmetric/claim checks), OAuth2 token acquisition/refresh, and auto secret redaction.
- **Protocol & Business Logic Engines:** GraphQL depth/alias/operation authz, HTTP/2 gRPC checks, WebSocket handshake/CSWSH/burst tests, 7 industry workflow YAML templates (`rules/workflows/*.yaml`), and controlled `--ssrf-callback-url` OOB verification.
- **Enterprise Persistence & Platform Web UI:** Single-file SQLite database (`--db`) with SHA-256 deduplication UIDs, analyst triage lifecycle, Attack Surface Management (`asm`), cross-environment delta comparison (`diff`), deterministic regression retesting (`regression`), scheduled maintenance windows (`schedule`), verified backup/restore (`db`), and RBAC-hardened Web UI (`serve`).
- **Executive & CI Deliverables:** Offline self-contained HTML reports, WeasyPrint PDF compliance reports, structured JSON, SARIF 2.1.0, CSV, and filterable HTML Posture Dashboards.

---

## Quick Start Installation

### Windows PowerShell
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\installation\install_windows.ps1
.\.venv\Scripts\tirweb.exe --version
```

### Linux / macOS
```bash
chmod +x scripts/installation/install_linux.sh
./scripts/installation/install_linux.sh
./.venv/bin/tirweb --version
```

### Docker (Python 3.12 + WeasyPrint + nuclei + trivy + testssl.sh)
```bash
docker build -t tirweb:1.0.0 .
docker run --rm tirweb:1.0.0 doctor
```

---

## Everyday Analyst Commands

```bash
# 1. Verify environment & validate YAML rulesets
tirweb --version
tirweb doctor
tirweb validate --checklist rules/tirweb_api_v1.yaml

# 2. Scaffold starter YAML configuration templates
tirweb init-config --out-dir ./configs

# 3. Discover API endpoints from specs + captures (replace with an authorized target or local lab)
tirweb discover --target https://example.com `
  --spec samples/openapi_sample.yaml `
  --graphql-schema samples/graphql_sample.graphql `
  --proto samples/service_sample.proto `
  --har samples/sample_traffic.har `
  --out inventory.json

# 4. Run Safe-Active Web + API scan with persistence & multi-format reports
tirweb scan --target https://example.com `
  --checklist rules/tirweb_api_v1.yaml `
  --client "Example Client" `
  --profile bfsi_fintech `
  --mode safe_active `
  --spec samples/openapi_sample.yaml `
  --identities samples/identities_sample.yaml `
  --db tirweb.db `
  --out report.html --json-out report.json --sarif-out findings.sarif --csv-out findings.csv

# Safe practice lab targets (only test systems you own or have written authorization for):
#   - https://example.com                  (benign baseline)
#   - http://127.0.0.1:3000                (local OWASP Juice Shop)
#   - http://127.0.0.1:8888                (local OWASP crAPI)
#   - http://127.0.0.1:8080/WebGoat        (local OWASP WebGoat)

# 5. Export Executive PDF & Interactive Posture Dashboard
tirweb report --input report.json --client "Enterprise Client" --out report.pdf
tirweb dashboard --db tirweb.db --out dashboard.html

# 6. Triage, Database Backup & Local RBAC Web UI
tirweb triage --db tirweb.db
tirweb db --db tirweb.db --backup backups/tirweb_bak.db --stats
tirweb user --db tirweb.db --add admin --role admin --token "<STRONG_SECRET>"
tirweb serve --db tirweb.db --host 127.0.0.1 --port 8787
```

---

## Repository Structure (`v1.0.0`)

```text
TIRweb/
├── tirweb/                  # Unified production package (core, discovery, api, protocols, engines, platform, templates)
├── rules/                   # Compliance checklists (tirweb_checklist_v1, tirweb_wstg_v42_full, tirweb_api_v1) & 7 workflows
├── scripts/
│   ├── installation/        # install_windows.ps1, install_linux.sh
│   ├── database/            # backup_restore.py
│   ├── verification/        # verify_release.py (self-security audit, lint, mypy, SHA-256 generator)
│   └── maintenance/         # build_docs.py, convert_wstg_excel.py
├── samples/                 # Sample OpenAPI, GraphQL, Proto, Auth, Identities, HAR & verified outputs/
├── deployment/cicd/         # GitHub Actions, GitLab CI, Azure Pipelines, Jenkinsfile
├── docs/                    # Complete End-User Operational Manual (HTML/PDF/MD), Quick Start, Reference, Excel & Release Notes
├── tests/                   # Unit, integration, protocol, platform, golden snapshot & v1.0.0 release verification tests
├── archive/                 # Historical pre-v1.0 drafts preserved for traceability
├── VERSION                  # Centralized release string (1.0.0)
├── CHANGELOG.md             # Release history
├── LICENSE                  # Apache-2.0
└── pyproject.toml           # PEP 621 build & dependency configuration
```

---

## End-User Documentation & Release Artifacts

- **Complete Operational Manual:** [TIRweb_User_Manual.md](docs/01_User_Manual/source/TIRweb_User_Manual.md) · `docs/01_User_Manual/TIRweb_User_Manual.html` · `docs/01_User_Manual/TIRweb_User_Manual.pdf`
- **Installation & Air-Gap Guide:** [Installation_Guide.md](docs/02_Installation_Guide/Installation_Guide.md) · `docs/02_Installation_Guide/Installation_Guide.html`
- **5-Minute Quick Start:** [Quick_Start_Guide.md](docs/03_Quick_Start/Quick_Start_Guide.md) · `docs/03_Quick_Start/Quick_Start_Guide.pdf`
- **Full Command & API Reference:** [Command_Reference.md](docs/05_Command_Reference/Command_Reference.md)
- **Troubleshooting Guide:** [Troubleshooting_Guide.md](docs/06_Troubleshooting/Troubleshooting_Guide.md) · `docs/06_Troubleshooting/Troubleshooting_Guide.pdf`
- **Analyst Execution Checklist (Excel):** `docs/07_Sample_Assessments/TIRweb_Analyst_Execution_Checklist.xlsx`
- **File Consolidation Register & Feature Matrix:** [File_Consolidation_Register.md](docs/04_Feature_Guides/File_Consolidation_Register.md) · [Feature_Coverage_Matrix.md](docs/04_Feature_Guides/Feature_Coverage_Matrix.md)
- **Security Review & Release Notes:** [Security_Review_Report.md](docs/10_Release_Notes/Security_Review_Report.md) · [Release_Notes_v1.0.0.md](docs/10_Release_Notes/Release_Notes_v1.0.0.md)

---

## Verification & Quality Checks

```bash
.\.venv\Scripts\python.exe scripts\verification\verify_release.py
.\.venv\Scripts\python.exe -m pytest -v --basetemp=.\.pytest_tmp
```
