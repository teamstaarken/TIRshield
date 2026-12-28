# TIRweb Version 1.0.0 — 5-Minute Quick Start Guide

**Product:** TIRweb (`Version 1.0.0 — Production`)  
**Audience:** Security Analysts, AppSec Engineers, Compliance Assessors  
**Prerequisite:** TIRweb installed via `.venv` or Docker (see `Installation_Guide.md`).

---

## Step 1: Verify Your Installation (30 Seconds)

Open a terminal in the `TIRweb` workspace and confirm version, built-in probes, and YAML rulepacks:

```bash
tirweb --version
tirweb doctor
tirweb validate --checklist rules/tirweb_api_v1.yaml
```

**Expected Output (Verified):**

```text
TIRweb
Version: 1.0.0
Release Type: Production

Valid TIRweb Checklist v1.0.0 (1 modules, 14 checks)
```

---

## Step 2: Discover Your API Attack Surface (1 Minute)

Aggregate REST OpenAPI/Swagger specs, GraphQL schemas/introspection, gRPC `.proto` contracts, and HAR traffic captures into a single deduplicated API inventory:

```bash
tirweb discover \
  --target http://localhost:8080 \
  --spec samples/openapi_sample.yaml \
  --graphql-schema samples/graphql_sample.graphql \
  --proto samples/service_sample.proto \
  --har samples/sample_traffic.har \
  --out samples/outputs/sample_inventory.json
```

**Verified Outcome:** Consolidates all protocols (`REST`, `GraphQL`, `gRPC`) into `sample_inventory.json` and prints a summary table (e.g., `9 endpoint(s)` across REST GET/POST, GraphQL queries/mutations, and gRPC unary/server-streaming RPCs).

---

## Step 3: Run a Safe-Active Web & API Assessment (2 Minutes)

Execute a baseline **Mode 2 (`safe_active`)** scan against an authorized staging target and export HTML, JSON, SARIF, and CSV deliverables simultaneously while persisting deduplicated findings to SQLite:

```bash
tirweb scan \
  --target http://localhost:8080 \
  --checklist rules/tirweb_api_v1.yaml \
  --client "Sample FinTech Corp" \
  --profile bfsi_fintech \
  --mode safe_active \
  --spec samples/openapi_sample.yaml \
  --graphql-schema samples/graphql_sample.graphql \
  --identities samples/identities_sample.yaml \
  --env staging \
  --db tirweb_sample.db \
  --out samples/outputs/sample_scan_report.html \
  --json-out samples/outputs/sample_scan_report.json \
  --sarif-out samples/outputs/sample_findings.sarif \
  --csv-out samples/outputs/sample_findings.csv
```

> **Production Safety Default:** If `--env production` is passed without `--confirm-authorized`, TIRweb automatically downgrades active probes to `passive` mode and records audit events.

---

## Step 4: Generate Executive PDF Report & Posture Dashboard (1 Minute)

Convert your JSON findings into an executive PDF report and an interactive standalone HTML Posture Dashboard:

```bash
tirweb report \
  --input samples/outputs/sample_scan_report.json \
  --client "Sample FinTech Corp" \
  --out samples/outputs/sample_scan_report.pdf

tirweb dashboard \
  --db tirweb_sample.db \
  --out samples/outputs/sample_dashboard.html
```

![TIRweb Executive Compliance Report Summary](../../docs/09_Screenshots/02_compliance_report_summary.png)

---

## Step 5: Triage Findings & Register API Ownership (30 Seconds)

Review deduplicated findings in SQLite, update triage disposition, or register your API asset in the Attack Surface Management (ASM) inventory:

```bash
# View deduplicated findings with stable 16-char UIDs
tirweb triage --db tirweb_sample.db

# Confirm a finding or mark as Risk Accepted with justification
tirweb triage --db tirweb_sample.db --uid bdb4d0f1bd32abcd --status CONFIRMED --analyst "Jane Doe"

# Register API asset metadata in ASM
tirweb asm --db tirweb_sample.db \
  --app OrdersPlatform --api-name FinTechOrdersAPI --env staging \
  --owner PlatformSecTeam --team Payments --exposure public --criticality critical \
  --inventory samples/outputs/sample_inventory.json
```

---

## Common Next Commands

| Goal | Command |
|---|---|
| Full OWASP WSTG v4.2 Web Audit (99 checks) | `tirweb scan -t https://staging.target -c rules/tirweb_wstg_v42_full.yaml --client "Acme" -o web_audit.html` |
| Generate Starter YAML Configs | `tirweb init-config --out-dir ./configs` |
| Save & Reuse Scan Profile | Add `--save-profile my_api` to `scan`, later run with `--load-profile my_api` |
| Launch Multi-User RBAC Web UI | `tirweb serve --db tirweb.db --admin-user admin --admin-token "<secret>"` |
| Backup SQLite Database | `tirweb db --db tirweb.db --backup backups/tirweb_bak.db --stats` |
