# TIRweb — End-User Operational Manual

**Product:** TIRweb — Unified Web Application & API Security Assessment Platform  
**Version:** `1.0.0`  
**Release Type:** `Production`  
**Target Audience:** Working-Level Cybersecurity Analysts, Penetration Testers, AppSec Engineers, Compliance Assessors  
**Authoritative Document Location:** `docs/01_User_Manual/source/TIRweb_User_Manual.md`

> **Document Scope Notice:** Every command, option, workflow, and output sample in this manual has been directly verified against consolidated **TIRweb Version 1.0.0 (Production)**. No programming or developer background is required to follow this manual independently.

---

## 1. Introduction to TIRweb

**TIRweb** (`Version 1.0.0 — Production`) is a unified Web Application and API Security Assessment Platform built for cybersecurity assessment teams. It brings classic OWASP Web Security Testing Guide (WSTG v4.2) web assessments together with full-spectrum API security testing (formerly separate TIRapi capabilities across REST, OpenAPI/Swagger, GraphQL, gRPC, WebSocket, and stateful business logic) under one consistent command-line interface (`tirweb`), optional RBAC web dashboard (`tirweb serve`), SQLite persistence engine, and audit-ready regulatory reporting engine.

Every assessment maps verified technical findings directly to Indian and global regulatory frameworks including **DPDP Act 2023 & DPDP Rules 2025**, **CERT-In Cyber Security Directions**, **RBI Digital Payment / Cybersecurity Guidelines**, **OWASP Top 10 / WSTG v4.2**, and **OWASP API Security Top 10 (2023)**.

---

## 2. Purpose and Capabilities

### Implemented Capabilities in Version 1.0.0
- **Unified Web & API Engine:** Single assessment pipeline supporting `passive`, `safe_active` (default), `comprehensive`, and `manual_assist` (Mode 4) execution.
- **24+ Native Python Async Web Probes:** TLS/HTTPS posture, Security Headers (`CSP`, `HSTS`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`), Cookie flags (`HttpOnly`/`Secure`/`SameSite`), CORS reflection, Error & Stack-Trace leakage, Subresource Integrity, CSRF, HPP, Open Redirect, Path Confusion, and differential IDOR.
- **API Discovery & Contract Ingestion:** OpenAPI 3.x / Swagger 2.0 specs, GraphQL SDL / introspection JSON, gRPC `.proto` files, HTTP Archive (`.har`) traffic files, and static JS route extraction.
- **Protocol & Authz Engines:** Multi-role BOLA/IDOR matrix, Broken Function Level Authorization (BFLA), Tenant Isolation, BOPLA/Mass Assignment, JWT/OIDC testing (`alg:none`, symmetric/claim weaknesses), GraphQL depth/alias/operation authz, Rate-Limit telemetry, Schema-Guided API Fuzzer, gRPC HTTP/2 checks, WebSocket handshake/CSWSH/burst tests, and 7 industry stateful business-logic workflow templates.
- **Production Safety Guardrails & Evidence Hygiene:** Automatic production-environment protection (`--env production` forces `passive` unless `--confirm-authorized`), automatic token/secret redaction, reproducible masked `curl` snippets, and scope-locked host guards.
- **Enterprise Persistence & Collaboration:** Embedded SQLite 3 database with finding deduplication (`UID`), analyst triage states, API Attack Surface Management (`ASM`), multi-environment drift comparison (`diff`), deterministic regression retesting (`regression`), scheduled maintenance-window scans (`schedule`), verified DB backup/restore (`db`), and a local RBAC Web UI (`serve`).
- **Multi-Format Executive & CI Deliverables:** Offline self-contained HTML reports, native PDF reports (via WeasyPrint), structured JSON, SARIF 2.1.0, CSV, and interactive HTML Posture Dashboards.

### Known Scope Boundaries & Limitations (Version 1.0.0)
1. **No Embedded MITM Proxy Server Daemon:** TIRweb forwards traffic through external intercepting proxies (`--proxy http://127.0.0.1:8080`) and consumes `.har` captures (`--har`), rather than acting as a standalone TLS intercepting listener.
2. **No Headless Browser SPA DOM Crawler:** Endpoint discovery uses HTTPx probing, JS route extraction, and API specs/HAR captures rather than executing client-side JavaScript in headless Chromium.
3. **gRPC Transport:** Native `httpx[http2]` performs HTTP/2 reflection, metadata authentication, and `.proto` contract validation cleanly; full compiled binary protobuf wire fuzzing is outside default Python-only mode.
4. **Database Engine:** Uses single-file SQLite 3 (`--db tirweb.db`) with verified hot backup/restore; multi-writer PostgreSQL clustering is reserved for a future version.

---

## 3. System Requirements

| Requirement | Minimum | Recommended |
|---|---|---|
| Operating System | Windows 10/11 (x64), Ubuntu 22.04+, Debian 12+, RHEL 9+, macOS 13+ | Same + Docker Desktop / OCI Engine |
| Python Runtime | Python `3.11+` | Python `3.12` or `3.14` |
| Memory / Storage | 4 GB RAM, 1 GB free disk | 8 GB RAM, 5 GB free disk |
| Optional CLIs | None (all 24+ HTTPx & API checks run natively) | `nuclei`, `trivy`, `testssl.sh` (bundled in `Dockerfile`) |
| PDF Generation | Optional (HTML report always available offline) | WeasyPrint with OS GTK3/Pango libs (or Docker) |

---

## 4. Installation and Setup

### Purpose & When to Use It
Prepare a dedicated virtual environment or container so TIRweb runs consistently without conflicting with OS Python packages.

### Procedure (Windows)
```powershell
cd C:\Path\To\TIRweb
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\installation\install_windows.ps1
```

### Procedure (Linux / macOS)
```bash
cd /path/to/TIRweb
chmod +x scripts/installation/install_linux.sh
./scripts/installation/install_linux.sh
```

### Procedure (Docker All-in-One Container)
```bash
docker build -t tirweb:1.0.0 .
docker run --rm tirweb:1.0.0 --version
```

### Verification (`tirweb --version` & `tirweb doctor`)
```text
$ tirweb --version
TIRweb
Version: 1.0.0
Release Type: Production
```
Run `tirweb doctor` to inspect Python runtime, 24+ native probes (`READY`), WeasyPrint PDF (`READY` or `HTML-ONLY`), and optional external scanners (`nuclei`, `trivy`, `testssl.sh`).

*Full installation & air-gapped wheelhouse steps are detailed in [Installation_Guide.md](../02_Installation_Guide/Installation_Guide.md).*

---

## 5. Initial Configuration

- **Purpose:** Generate clean starter YAML templates so analysts never need to craft YAML syntax from scratch.
- **When to Use It:** At the start of every new engagement or client onboarding.
- **Command:**
  ```bash
  tirweb init-config --out-dir ./my_assessment_configs
  ```
- **Output Created:**
  - `my_assessment_configs/auth_sample.yaml` — Primary token/header/cookie & OAuth2 template.
  - `my_assessment_configs/identities_sample.yaml` — Multi-role test user template (`user_alice`, `user_bob`, `manager`, `admin`).
  - `my_assessment_configs/openapi_sample.yaml` — Reference OpenAPI 3.0.3 schema.
  - `my_assessment_configs/workflow_sample.yaml` — Reference stateful workflow sequence.
- **Reusable Scan Profiles:** Save repeated target/rulepack options by adding `--save-profile <name>` to any `tirweb scan` command; inspect saved profiles with `tirweb profile`, and recall them on subsequent scans with `--load-profile <name>`.

---

## 6. Application Startup

TIRweb operates in two primary operational modes:
1. **Direct CLI Execution:** Invoke `tirweb <subcommand> ...` in your terminal for scripted, CI/CD, or ad-hoc scans.
2. **Persistent Web UI & REST Platform Server (`tirweb serve`):**
   ```bash
   tirweb serve --db ./tirweb.db --host 127.0.0.1 --port 8787
   ```
   Open `http://127.0.0.1:8787` in Microsoft Edge, Chrome, or Firefox. Always keep `--host 127.0.0.1` for local workstation use, or front with an internal TLS reverse proxy for shared team use.

---

## 7. User Login and Authentication

The TIRweb Platform Web UI (`tirweb serve`) enforces Bearer-token RBAC authentication for all API operations.

### Provisioning & Listing Users
```bash
# Create an Admin user
tirweb user --db tirweb.db --add alice_admin --role admin --token "AdminSecret-2026!"

# Create an Analyst user
tirweb user --db tirweb.db --add bob_analyst --role analyst --token "AnalystSecret-2026!"

# Create a Read-Only Viewer (Auditor/Compliance)
tirweb user --db tirweb.db --add carol_viewer --role viewer --token "ViewerSecret-2026!"

# List provisioned RBAC accounts (tokens remain hashed in SHA-256 and never display)
tirweb user --db tirweb.db --list
```

### Role Permission Matrix

| Role | View Dashboard & Findings | Triage & ASM Ownership | Manual Test | Launch Active Scans (`POST /api/scans`) |
|---|---|---|---|---|
| `viewer` | Yes | No (`403`) | No (`403`) | No (`403`) |
| `analyst` | Yes | Yes | Yes | No (`403`) |
| `admin` | Yes | Yes | Yes | Yes |

### Authenticating in the Browser UI / REST API
- Paste your assigned Bearer token into the **API Token** field on the live dashboard or send `Authorization: Bearer <token>` in API automation.
- Verify connectivity anytime without authentication via `GET /api/health` (`{"status": "ok", "version": "1.0.0", "release_type": "Production"}`).

---

## 8. Dashboard Navigation

Export a standalone offline dashboard snapshot anytime with:
```bash
tirweb dashboard --db tirweb.db --out tirweb_dashboard.html
```
Or view it live at `http://127.0.0.1:8787` during `tirweb serve`.

![TIRweb Posture Dashboard UI](../../docs/09_Screenshots/01_posture_dashboard.png)

### Key Interface Regions
1. **Top Header:** Displays official `TIRweb v1.0.0 (Production)`, active environment scope, and generation timestamp.
2. **Executive KPI Tiles:** Real-time counts for Registered APIs, Total Endpoints, Authenticated Endpoints, Unauthenticated Endpoints, Critical/High Open Findings, Missing Auth Signals, Weak AuthZ (BOLA/BFLA), Deprecated APIs, and Latest Coverage %.
3. **Guided Assessment Workflow Bar:** Analyst-friendly step bar (`Target` + `Checklist Ruleset` + `Profile` + `Safe Mode` selector -> `Generate CLI Command` copy-paste builder).
4. **Section 1 — API Inventory & Attack Surface Ownership:** Displays registered apps, owners, teams, internet exposure (`public`/`internal`), and criticality.
5. **Section 2 — Deduplicated Findings & Analyst Triage:** Interactive filter bar supporting **Application/Target (`fltApp`)**, **Environment**, **Severity**, **Triage Status**, **Date**, and free-text search across UIDs, endpoints, and titles.

---

## 9. Creating a New Assessment

- **Purpose:** Launch a structured Web and/or API security assessment and produce compliance deliverables.
- **Required Inputs:**
  1. Authorized Target URL (`--target`)
  2. Validated Checklist YAML (`--checklist`)
  3. Client / Entity Name (`--client`)
- **Checklist Selection Guide:**
  - `rules/tirweb_checklist_v1.yaml` — Core 42-check hybrid baseline (DPDP/CERT-In/RBI mapped).
  - `rules/tirweb_wstg_v42_full.yaml` — Full 99-check OWASP WSTG v4.2 Web Application audit.
  - `rules/tirweb_api_v1.yaml` — Dedicated 14-check OWASP API Top 10 (2023) + DPDP Rules 2025 API suite.
- **Domain Profile Options (`--profile`):** `core`, `bfsi_fintech`, `saas_multitenant`, `healthcare_pii`, `ecommerce`.
- **Execution Modes (`--mode`):**
  - `passive`: Zero invasive payloads; header/spec/metadata analysis only.
  - `safe_active` *(Recommended default)*: Controlled read-safe checks, BOLA/BFLA, header/CORS/GraphQL probes.
  - `comprehensive`: Includes heavier schema fuzzing, WebSocket burst, and multi-step workflow abuse checks.
  - `manual_assist`: Used via `tirweb manual-test` for controlled analyst single-endpoint probes.

---

## 10. Assessment Scope Configuration

Protect non-target systems using built-in scope & environment guardrails:

| Flag | Default | Operational Behavior |
|---|---|---|
| `--strict-scope` | Enabled (`True`) | Blocks redirects or probe URLs resolving outside the `--target` hostname unless listed via `--allow-host`. |
| `--allow-host` | None | Repeatable flag whitelisting sibling microservice/SSO hosts in scope (e.g., `--allow-host auth.example.in`). |
| `--rate-limit` | `15.0` req/s | Caps probe concurrency rate to avoid overloading staging/UAT APIs. |
| `--max-requests` | `250` requests | Hard cap on HTTP probes executed per scan. |
| `--env` | `staging` | `development`, `testing`, `staging`, or `production`. |
| `--engagement-id` | `LOCAL-ENGAGEMENT` | Recorded in audit logs & cover sheet (e.g., `CRQ-2026-0891`). |
| `--confirm-authorized` | `False` | Mandatory safeguard: `--env production` automatically downgrades active scans to `passive` unless this flag is supplied. |

---

## 11. Web Application Assessment

### Purpose & When to Use It
Evaluate traditional server-rendered web portals, admin consoles, login pages, HTTP transport, cookies, and web misconfigurations against OWASP WSTG v4.2 and Indian compliance standards.

### Procedure & Verified Command
```bash
tirweb scan \
  --target https://staging-portal.example.in \
  --checklist rules/tirweb_wstg_v42_full.yaml \
  --client "Enterprise Corp" \
  --profile core \
  --mode safe_active \
  --auth-file my_assessment_configs/auth_sample.yaml \
  --db tirweb.db \
  --out reports/web_audit_report.html \
  --json-out reports/web_audit_report.json
```
*For offline verification without sending network packets, add `--dry-run`.*

### Findings Produced
Covers TLS ciphers/HSTS, cookie `HttpOnly`/`Secure`/`SameSite`, security headers, directory/metafile discovery, error stack-trace disclosure, CORS misconfiguration, Open Redirect, CSRF anti-forgery tokens, SRI tags, HTTP Parameter Pollution (HPP), and optional Nuclei/Trivy/testssl.sh results when installed.

---

## 12. REST API Assessment

### Purpose & When to Use It
Assess JSON/REST API endpoints against OWASP API Top 10 (2023) controls (BOLA, BFLA, Broken Auth, BOPLA, Resource Consumption, SSRF, Security Misconfiguration, Improper Inventory).

### Procedure & Command
```bash
tirweb scan \
  --target https://api-staging.example.in \
  --checklist rules/tirweb_api_v1.yaml \
  --client "Sample FinTech Corp" \
  --profile bfsi_fintech \
  --mode safe_active \
  --spec samples/openapi_sample.yaml \
  --identities samples/identities_sample.yaml \
  --db tirweb.db \
  --out reports/api_audit_report.html \
  --sarif-out reports/api_findings.sarif \
  --csv-out reports/api_findings.csv
```

### Expected Output Table (Verified Run Excerpt)
```text
TIRweb Execution Summary (bfsi_fintech) — 8 of 14 conclusively assessed
├── API-IAM-001 (Critical) | 2 of 3 bindings executed | FAIL | Findings: 1 (BOLA)
├── API-IAM-002 (Critical) | 2 of 3 bindings executed | FAIL | Findings: 6 (BFLA)
├── API-IAM-003 (Critical) | 3 of 4 bindings executed | FAIL | Findings: 3 (Broken Auth)
├── API-INF-002 (Medium)   | 1 of 2 bindings executed | FAIL | Findings: 3 (Rate Limit)
└── API-INF-004 (Medium)   | 4 of 4 bindings executed | FAIL | Findings: 8 (Headers/TLS)
```

---

## 13. OpenAPI / Swagger Import

### Purpose & When to Use It
Eliminate blind guessing by feeding machine-readable API contracts directly into `discover` and `scan`. Both OpenAPI `3.0.x` (YAML/JSON with `$ref` resolution) and Swagger `2.0` are supported.

### Procedure
```bash
# Local specification
tirweb discover --target https://staging.example.in --spec samples/openapi_sample.yaml --out inventory.json

# Authenticated remote specification URL
tirweb discover --target https://staging.example.in \
  --spec https://staging.example.in/openapi.json \
  --auth-file my_assessment_configs/auth_sample.yaml \
  --out inventory.json
```
Pass `--spec <path_or_url>` directly to `tirweb scan` so parameterized routes like `/orders/{orderId}` automatically populate BOLA, fuzzing, and rate-limit targets.

---

## 14. GraphQL Assessment

### Purpose & When to Use It
Assess GraphQL APIs for exposed schema introspection (`__schema`), missing query depth limits, alias batching DoS (`API-INF-003`), sensitive field exposure (e.g., PII fields), and unauthenticated/low-privilege mutation access (`API-PRO-002`).

### Procedure
```bash
tirweb scan \
  --target https://staging.example.in \
  --checklist rules/tirweb_api_v1.yaml \
  --client "GraphQL App" \
  --graphql-schema samples/graphql_sample.graphql \
  --auth-file my_assessment_configs/auth_sample.yaml \
  --out reports/graphql_audit.html
```
**Common Troubleshooting:** If introspection is intentionally disabled in staging, always supply the SDL `.graphql` file via `--graphql-schema` so operation-level authz checks still test every Query and Mutation.

---

## 15. gRPC Assessment

### Purpose & When to Use It
Parse `.proto` service contracts via `discover` and test HTTP/2 gRPC endpoints for unauthenticated reflection, plaintext gRPC exposure, and metadata authorization gaps (`API-PRO-001` / `tirweb/protocols/grpc.py`).

### Procedure
1. Discover services and streaming RPC methods:
   ```bash
   tirweb discover --target https://grpc-staging.example.in --proto samples/service_sample.proto --out grpc_inventory.json
   ```
2. Include `--proto samples/service_sample.proto` in `tirweb scan`.
3. **Limitation:** TIRweb v1.0.0 probes gRPC over `httpx[http2]` and analyzes `.proto` contract metadata cleanly; binary compiled protobuf message fuzzing requires external service stubs.

---

## 16. WebSocket Assessment

### Purpose & When to Use It
Evaluate `ws://` / `wss://` real-time endpoints for cleartext WebSocket usage, Cross-Site WebSocket Hijacking (CSWSH via spoofed `Origin` handshake), unauthenticated frame acceptance, and excessive message burst/oversize handling (`API-PRO-002`).

### Procedure
Supply WebSocket endpoints explicitly (`-e ws://...` or from inventory/spec) during `tirweb scan --mode safe_active` (burst & oversize stress checks execute under `--mode comprehensive`).

---

## 17. Authentication and JWT Testing

### Purpose & When to Use It
Validate token/session lifecycle, OAuth2 client-credentials acquisition/refresh, and JSON Web Token (`JWT`) cryptographic hygiene (`API-IAM-003` / `API-IAM-004`).

### What TIRweb Tests Automatically
- Rejection vs acceptance of malformed Bearer tokens (`Bearer invalid.token.sig`).
- JWT `alg: none` unsigned acceptance tests.
- Symmetric weak/confusion header indicators, missing expiration (`exp`), excessive TTLs, and embedded PII claims (`email`, `aadhaar`, `pan`, `phone`).
- Automatic Bearer token retrieval and refresh when `oauth2` blocks are configured in `auth_sample.yaml`.

### Authentication Input Options
- Inline token: `--bearer-token "$TOKEN"` or env var `TIRWEB_BEARER_TOKEN`.
- Custom header/cookie: `-H "X-API-Key: abc"` / `-b "session=xyz"`.
- Structured file: `--auth-file my_assessment_configs/auth_sample.yaml`.

---

## 18. BOLA / IDOR Testing

### Purpose & When to Use It
Detect Broken Object Level Authorization (`API1:2023` / OWASP WSTG `ATHZ-04`) where User B can read or mutate objects belonging to User A.

### Prerequisites & Required Input
Define at least **two distinct identities** with `owned_ids` in `identities.yaml` (see `samples/identities_sample.yaml`):
```yaml
roles:
  user_alice:
    role: user
    owned_ids: ["ORD-101"]
    bearer_token: "<ALICE_TOKEN>"
  user_bob:
    role: user
    owned_ids: ["ORD-202"]
    bearer_token: "<BOB_TOKEN>"
```
Alternatively, pass `--auth-file userA.yaml --secondary-auth-file userB.yaml` for differential HTTP response comparison.

### Execution & Interpretation
Run `tirweb scan` with `--identities identities.yaml --spec openapi_sample.yaml`. When `user_bob` requests `/orders/ORD-101` (owned by `user_alice`) and receives `HTTP 200` with matching schema/owner data instead of `403`/`404`, TIRweb records a **Critical `API-IAM-001` BOLA** finding with redacted evidence.

---

## 19. BFLA Testing

### Purpose & When to Use It
Detect Broken Function Level Authorization (`API5:2023`) where low-privilege roles (`user`) or `anonymous` callers successfully invoke administrative or privileged endpoints (e.g., `/admin/audit-export`).

### Execution & Interpretation
Define `user` and `admin` roles in `identities.yaml` and run `tirweb scan`. TIRweb automatically replays every discovered route across `anonymous`, `user`, `manager`, and `admin` contexts and flags `API-IAM-002` whenever lower-privilege identities receive `2xx` responses on admin/privileged actions.

---

## 20. Business Logic Testing

### Purpose & When to Use It
Validate stateful multi-step API workflows that isolated single-request scanners miss (skip-step execution, idempotency replay attacks, stale state transitions, price/quantity tampering — `API-LOG-001`).

### Available Ready-to-Use Templates (`rules/workflows/`)
- `banking_transfer.yaml` (UPI/IMPS transfer initiation -> OTP verification -> confirmation)
- `ecommerce_checkout.yaml` (cart -> coupon -> checkout -> payment confirm)
- `healthcare_records.yaml`
- `insurance_claims.yaml`
- `education_lms.yaml`
- `government_portal.yaml`
- `saas_tenant_admin.yaml`

### Procedure
```bash
tirweb scan \
  --target https://staging-bank.example.in \
  --checklist rules/tirweb_api_v1.yaml \
  --client "BFSI App" \
  --workflow rules/workflows/banking_transfer.yaml \
  --auth-file auth.yaml \
  --mode comprehensive \
  --out banking_logic_report.html
```

---

## 21. API Fuzzing

### Purpose & When to Use It
Send bounded, non-destructive boundary, type-confusion, SQL/command error canary, CRLF header injection, and `Content-Type` confusion probes guided by your OpenAPI request schemas (`--mode safe_active` or `comprehensive`).

### Procedure & Safeguards
- Triggered automatically during `tirweb scan` whenever `--spec` provides parameter/body schemas or via Web UI/CLI probes on `--endpoint`.
- Bound by `--max-requests` and `--rate-limit` so fuzzing remains safe on staging infrastructure.

---

## 22. Proxy and Traffic Analysis

### Routing Scans Through an External Proxy (`--proxy`)
Observe every request/response live in Burp Suite or OWASP ZAP:
```bash
tirweb scan --target https://staging.example.in --checklist rules/tirweb_api_v1.yaml \
  --client "Proxy Observe" --proxy http://127.0.0.1:8080 --insecure --out proxied_report.html
```

### Passive Ingestion from Captured Traffic (`--har`)
Import browser or mobile proxy `.har` recordings without sending intrusive requests:
```bash
tirweb discover --target https://staging.example.in --har samples/sample_traffic.har --out har_inventory.json
```

---

## 23. Vulnerability Validation (`regression` & `manual-test`)

Before marking any remediation verified or confirming an ambiguous `HYBRID_REVIEW` finding:

1. **Controlled Single-Endpoint Verification (Mode 4):**
   ```bash
   tirweb manual-test \
     --target https://staging.example.in \
     --endpoint /api/v1/orders/ORD-101 \
     --method GET \
     --auth-file auth_bob.yaml
   ```
   Outputs masked request/response headers, status code, security signals, and ready-to-paste masked `curl`.

2. **Automated Fix Verification (`tirweb regression`):**
   ```bash
   tirweb regression \
     --target https://staging.example.in \
     --checklist rules/tirweb_api_v1.yaml \
     --db tirweb.db \
     --auth-file auth_bob.yaml \
     --out retest_results.json
   ```
   Deterministically retests previously `OPEN`/`CONFIRMED` rules and reports `FIXED` vs `STILL_VULNERABLE`.

---

## 24. Evidence Collection

TIRweb automatically attaches audit-grade evidence to every finding:
- Exact HTTP Method, Endpoint, Protocol (`rest`/`graphql`/`grpc`/`websocket`/`web`), and Status Code.
- **Automatic Redaction:** `Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, and URL query tokens are masked prior to storage in SQLite, JSON, SARIF, HTML, PDF, and audit logs.
- **Deterministic Reproduction:** Every evidence bundle captures a redacted HTTP request snippet, masked response excerpt, and copyable `curl` command.
- **Structured Engagement Audit Log:** Add `--audit-log audit_events.jsonl` to record timestamped safety decisions and scan actions.

---

## 25. Finding Interpretation & Triage

### Check Status Values
- `NO_ISSUES_FOUND`: Executed all bindings; no vulnerability detected.
- `FAIL`: Confirmed vulnerability finding(s) recorded under that control.
- `HYBRID_REVIEW`: Automated probes executed cleanly, **human analyst review recommended** for context-dependent business risk.
- `MANUAL_PLAYBOOK`: Design/process control requiring manual auditor walkthrough.
- `INCONCLUSIVE` / `SKIPPED`: Insufficient inputs (e.g., missing secondary identity for BOLA).

### Finding Triage Lifecycle (`tirweb triage`)
Each unique finding receives a deterministic 16-character `UID`. Update status safely:
```bash
tirweb triage --db tirweb.db
tirweb triage --db tirweb.db --uid bdb4d0f1bd32abcd --status CONFIRMED --analyst "Jane Doe" --justification "Confirmed cross-tenant read"
```
Valid states: `OPEN`, `CONFIRMED`, `FALSE_POSITIVE`, `RISK_ACCEPTED`, `FIXED`, `REOPENED`. (Note: If a `FIXED` finding reappears in a later scan, TIRweb automatically flips it to `REOPENED`.)

---

## 26. Report Generation

Export any combination of five deliverables simultaneously or post-scan:

| Format | Flag / Command | Primary Audience |
|---|---|---|
| Standalone HTML | `--out report.html` | Executive stakeholders, auditors, offline archiving |
| Native PDF | `--out report.pdf` or `tirweb report -i scan.json --client "Corp" -o report.pdf` | Formal management sign-off & regulatory submission |
| Structured JSON | `--json-out report.json` | Archiving, `tirweb diff`, downstream automation |
| SARIF 2.1.0 | `--sarif-out findings.sarif` | GitHub Code Scanning / Azure DevOps / IDE alerts |
| Tabular CSV | `--csv-out findings.csv` | Jira import / Excel tracking |

![TIRweb Executive Compliance Report](../../docs/09_Screenshots/02_compliance_report_summary.png)

---

## 27. Assessment History, Trends, ASM & Multi-Env Diff

- **SQLite Persistence (`--db`):** Stores every scan run, finding history, triage trail, schedules, and RBAC users in one SQLite file.
- **Database Backup & Integrity Check:**
  ```bash
  tirweb db --db tirweb.db --backup backups/tirweb_$(date +%F).db --stats
  tirweb db --db tirweb.db --restore backups/tirweb_2026-12-05.db
  ```
- **API Attack Surface Management (`tirweb asm`):** Track application ownership, team, public/internal exposure, and undocumented shadow/deprecated endpoint alerts.
- **Cross-Environment Comparison (`tirweb diff`):** Compare `staging` vs `production` JSON reports or API inventories to surface newly introduced drift or environment regressions.

---

## 28. Online and Offline Execution

- **100% Offline Workflows:** `validate`, `report` (JSON -> HTML/PDF), `discover` (from local OpenAPI/GraphQL/Proto/HAR files), `dashboard`, `triage`, `diff`, `db`, `init-config`, `profile`, `user`, and `scan --dry-run` run **with zero network access**.
- **Standalone Offline Deliverables:** Generated HTML reports, Posture Dashboards, and this HTML Manual contain inline CSS/SVG/images and work locally with no CDN or internet connection.
- **CI/CD Pipelines:** Ready-to-use templates live under `deployment/cicd/` for GitHub Actions, GitLab CI, Azure Pipelines, and Jenkins using `--fail-on high` quality gates.

---

## 29. Troubleshooting

Quick Reference (see [Troubleshooting_Guide.md](../06_Troubleshooting/Troubleshooting_Guide.md) for full details):
- Run `tirweb doctor` first to diagnose Python, probes, WeasyPrint, and external binaries.
- Production scan running passive-only? Pass `--confirm-authorized` + `--engagement-id` alongside `--env production`.
- BOLA/BFLA `SKIPPED`? Verify `--identities` or `--secondary-auth-file` contains 2+ valid tokens.
- Self-signed staging TLS error? Use `--ca-bundle <corp_ca.pem>` or `-k` (`--insecure`).
- `POST /api/scans` HTTP `400`? Ensure checklist path sits inside `rules/`.
- Need to recover SQLite state? Restore via `tirweb db --db tirweb.db --restore <backup.db>`.

---

## 30. Security and Operational Precautions

1. **Written Authorization Mandatory:** Never scan production or third-party infrastructure without documented change-control authorization (`--engagement-id`). Keep `--confirm-authorized` strictly for approved production windows.
2. **Protect Credential Files & DB Backups:** Never commit real `auth.yaml`, `identities.yaml`, or populated `tirweb.db` SQLite databases (containing RBAC hashes or findings) into public version control.
3. **Host Web UI Responsibly:** Bind `tirweb serve` to `127.0.0.1` on analyst laptops; terminate TLS via an enterprise reverse proxy if exposing `tirweb serve` on a shared team subnet.
4. **Rotate Tokens Regularly:** Replace sample placeholder tokens before testing and delete ephemeral assessment configs once deliverables are archived.

---

## Appendix A: End-to-End Practical Training Scenarios (§15.3)

Complete guided hands-on labs covering:
1. Installation check & config scaffolding (`init-config`)
2. OWASP WSTG v4.2 Web Assessment
3. OpenAPI-driven REST API Assessment + Saved Profile
4. GraphQL Schema & Introspection Assessment
5. Multi-Identity BOLA/BFLA & JWT Testing
6. Manual Verification, Triage & Final PDF/Dashboard Generation

All lab scripts, inputs, and generated outputs are available in:
- [Analyst_Training_Exercises.md](../08_Training/Analyst_Training_Exercises.md)
- [Sample_Assessments_Walkthrough.md](../07_Sample_Assessments/Sample_Assessments_Walkthrough.md)
- Verified artifacts in `samples/outputs/` and `docs/07_Sample_Assessments/TIRweb_Analyst_Execution_Checklist.xlsx`.
