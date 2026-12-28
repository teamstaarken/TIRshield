# TIRweb Version 1.0.0 — Complete CLI & REST API Command Reference

**Product:** TIRweb (`Version 1.0.0 — Production`)  
**Entrypoint:** `tirweb` (or `python -m tirweb.cli`)

---

## 1. Global Options

| Option | Short | Description |
|---|---|---|
| `--version` | `-V` | Print official TIRweb product name, version (`1.0.0`), release type (`Production`), and exit. |
| `--help` | | Display CLI help text and available subcommands. |

---

## 2. Subcommand Directory

| Command | Category | Purpose |
|---|---|---|
| `version` | Diagnostics | Display official TIRweb version and release metadata. |
| `doctor` | Diagnostics | Inspect Python runtime, built-in 24+ probes, WeasyPrint PDF status, and external scanners (`nuclei`, `trivy`, `testssl.sh`). |
| `validate` | Governance | Validate checklist YAML syntax, regex patterns, tool bindings, and Indian/Global regulatory mappings. |
| `scan` | Assessment | Run unified Web & API security assessment (all 4 execution modes) and generate reports/persisted findings. |
| `discover` | Discovery | Aggregate OpenAPI/Swagger, GraphQL SDL/Introspection, gRPC `.proto`, HAR, and JS routes into a unified API inventory JSON. |
| `report` | Reporting | Render a standalone HTML or PDF compliance report from an existing TIRweb JSON report. |
| `manual-test` | Assisted | Execute a controlled Mode 4 single-endpoint HTTP test with redacted evidence and reproduction `curl`. |
| `triage` | Platform | List deduplicated findings from SQLite or update finding lifecycle status (`OPEN`, `CONFIRMED`, `FALSE_POSITIVE`, `RISK_ACCEPTED`, `FIXED`, `REOPENED`). |
| `asm` | Platform | Register/inspect API Attack Surface Management ownership, criticality, shadow/deprecated/unauthenticated posture. |
| `diff` | Platform | Compare two inventory or assessment JSON snapshots for API drift and environment posture comparison. |
| `regression` | Verification | Deterministically retest prior open/confirmed API findings against a live target to verify fixes. |
| `schedule` | Automation | Create/update recurring scheduled scans with maintenance windows and execute due schedules. |
| `dashboard` | Reporting | Export a standalone interactive HTML Posture Dashboard & Trend Report from SQLite. |
| `serve` | Web UI | Start the local RBAC-authenticated TIRweb Platform Web UI & REST API (`http://127.0.0.1:8787`). |
| `user` | Security | Provision, update Role (`admin`/`analyst`/`viewer`), or list RBAC users (`--list`). |
| `db` | Operations | Inspect SQLite table counts (`--stats`), create verified backups (`--backup`), or restore (`--restore`). |
| `init-config` | Usability | Scaffold starter YAML templates (`auth`, `identities`, `openapi`, `workflow`) for analysts. |
| `profile` | Usability | List reusable scan profiles saved under `~/.tirweb/profiles/`. |

---

## 3. Detailed Reference by Command

### 3.1 `tirweb version`
```bash
tirweb version
tirweb --version
```
Displays:
```text
TIRweb
Version: 1.0.0
Release Type: Production
```

### 3.2 `tirweb doctor`
```bash
tirweb doctor
```
Checks Python version, 24+ native HTTPx probes, WeasyPrint PDF readiness (`READY` vs `HTML-ONLY`), and external binaries (`nuclei`, `trivy`, `testssl.sh`).

### 3.3 `tirweb validate`
```bash
tirweb validate --checklist <path>
```
| Parameter | Short | Required | Default | Description |
|---|---|---|---|---|
| `--checklist` | `-c` | Yes | — | Path to checklist YAML (`rules/tirweb_checklist_v1.yaml`, `rules/tirweb_wstg_v42_full.yaml`, `rules/tirweb_api_v1.yaml`). |

### 3.4 `tirweb scan`
```bash
tirweb scan --target <url> --checklist <path> --client <name> [OPTIONS]
```

**Core Assessment Options:**

| Parameter | Short | Default | Description |
|---|---|---|---|
| `--target` | `-t` | Required | Target base URL (e.g., `https://staging.example.in`). |
| `--checklist` | `-c` | Required | Path to TIRweb YAML checklist. |
| `--client` | | Required | Client or entity name displayed on cover header. |
| `--profile` | `-p` | `core` | Application profile: `core`, `bfsi_fintech`, `saas_multitenant`, `healthcare_pii`, `ecommerce`. |
| `--auditor` | | `Security Assessment Team` | Assessing organization name. |
| `--mode` | | `safe_active` | Execution mode: `passive`, `safe_active`, `comprehensive`, `manual_assist`. |
| `--dry-run` | | `false` | Plan execution and validate checks without network probes or external binaries. |
| `--automated-only` | | `false` | Skip checks marked purely manual-only. |

**Authentication & Multi-Role Options:**

| Parameter | Short | Default | Description |
|---|---|---|---|
| `--header` | `-H` | `None` | Custom request header `'Name: Value'` (repeatable). |
| `--bearer-token` | | Env `TIRWEB_BEARER_TOKEN` | Bearer token for primary identity. |
| `--cookie` | `-b` | `None` | Session cookie `'name=value'` (repeatable). |
| `--auth-file` | | `None` | Primary JSON/YAML auth file (headers, bearer_token, cookies, OAuth2). |
| `--secondary-auth-file` | | `None` | Secondary identity file for differential IDOR/BOLA comparison. |
| `--identities` | | `None` | Multi-role identity matrix YAML (User A, User B, Manager, Admin, tenant/owned IDs). |

**API Discovery, Protocol & Safety Guardrails:**

| Parameter | Short | Default | Description |
|---|---|---|---|
| `--endpoint` | `-e` | `None` | Explicit relative paths to probe (repeatable, e.g., `/api/v1/orders`). |
| `--spec` | | `None` | Local file path or HTTP/S URL to OpenAPI v3 / Swagger v2 spec. |
| `--har` | | `None` | HAR traffic capture file for passive endpoint & parameter extraction. |
| `--graphql-schema` | | `None` | GraphQL SDL (`.graphql`) or introspection JSON for query/mutation testing. |
| `--proto` | | `None` | gRPC `.proto` contract file for RPC security analysis. |
| `--workflow` | | `None` | Stateful business-logic sequence YAML (`rules/workflows/*.yaml`). |
| `--ssrf-callback-url` | | `None` | Explicitly authorized controlled OOB SSRF listener URL. |
| `--env` | | `staging` | Environment tier: `development`, `testing`, `staging`, `production`. |
| `--engagement-id` | | `LOCAL-ENGAGEMENT` | Signed engagement/authorization ticket ID logged in audit evidence. |
| `--confirm-authorized` | | `false` | Explicit authorization flag required before non-passive probes on `production`. |
| `--audit-log` | | `None` | Optional JSONL structured audit trail file path. |

**Network, Transport & Rate Control Options:**

| Parameter | Short | Default | Description |
|---|---|---|---|
| `--proxy` | | `None` | HTTP/SOCKS proxy URL (e.g., `http://127.0.0.1:8080` for Burp/MITM observation). |
| `--insecure` | `-k` | `false` | Disable TLS certificate verification (staging/self-signed targets). |
| `--ca-bundle` | | `None` | Custom CA certificate `.pem` bundle path. |
| `--timeout` | | `60` | Subprocess timeout in seconds per external scanner binding. |
| `--rate-limit` | | `15.0` | Maximum HTTP probe requests per second (`<= 0` unlimited). |
| `--max-requests` | | `250` | Maximum HTTP probe requests across the entire scan budget. |
| `--allow-host` | | `None` | Additional authorized hostname for scope guard (repeatable). |
| `--strict-scope` | | `true` | Restrict probe requests exclusively to target host and `--allow-host`. |

**Output, Persistence & Profile Options:**

| Parameter | Short | Default | Description |
|---|---|---|---|
| `--out` | `-o` | `tirweb_audit_report.html` | Primary report output (`.html`, `.pdf`, `.json`, `.sarif`, `.csv`). |
| `--json-out` | | `None` | Additional JSON report export path. |
| `--sarif-out` | | `None` | Additional SARIF 2.1.0 CI/CD code-scanning export path. |
| `--csv-out` | | `None` | Additional flat CSV export path. |
| `--fail-on` | | `none` | Exit non-zero (`code 2`) if findings meet threshold: `critical`, `high`, `medium`, `low`, `none`. |
| `--db` | | `None` | SQLite database path for deduplication, trend storage, and ASM. |
| `--save-profile` | | `None` | Save scan flags as a reusable named profile under `~/.tirweb/profiles/`. |
| `--load-profile` | | `None` | Load saved defaults before running scan. |

### 3.5 `tirweb discover`
```bash
tirweb discover --target <url> [--spec <path>] [--har <path>] [--graphql-schema <path>] [--proto <path>] [--auth-file <path>] [--insecure] [--out tirweb_api_inventory.json]
```

### 3.6 `tirweb triage`
```bash
tirweb triage [--db tirweb.db] [--uid <uid> --status <STATE> --analyst <name> --justification <reason>]
```
Supported triage states: `OPEN`, `CONFIRMED`, `FALSE_POSITIVE`, `RISK_ACCEPTED`, `FIXED`, `REOPENED`.

### 3.7 `tirweb asm`
```bash
tirweb asm --db tirweb.db [--app <name> --api-name <name> --env <env> --owner <owner> --team <team> --exposure <public|internal|partner> --criticality <critical|high|medium|low> --inventory <inventory.json>] [--out asm_summary.json]
```

### 3.8 `tirweb diff` & `tirweb regression`
```bash
tirweb diff --baseline baseline.json --current current.json [--baseline-env staging] [--compare-env production] [--out diff.json]

tirweb regression --target https://staging.target --checklist rules/tirweb_api_v1.yaml [--db tirweb.db | --baseline-report old.json] [--auth-file auth.yaml] [--out retests.json]
```

### 3.9 `tirweb schedule`
```bash
tirweb schedule --db tirweb.db [--name nightly_api --target https://staging.target --checklist rules/tirweb_api_v1.yaml --env staging --interval 1440 --window-start 01:00 --window-end 04:00] [--confirm-authorized] [--run-due]
```

### 3.10 `tirweb serve`, `tirweb user`, `tirweb db`
```bash
# User management
tirweb user --db tirweb.db --add analyst1 --role analyst --token "StrongTokenHere"
tirweb user --db tirweb.db --list

# Web UI & REST API server
tirweb serve --db tirweb.db --host 127.0.0.1 --port 8787

# Database maintenance
tirweb db --db tirweb.db --stats
tirweb db --db tirweb.db --backup backups/tirweb_20261205.db
tirweb db --db tirweb.db --restore backups/tirweb_20261205.db
```

---

## 4. Platform REST API Endpoints (`tirweb serve`)

All `/api/*` endpoints (except `/api/health`) require `Authorization: Bearer <token>`.

| Method & Path | Minimum Role | Request / Response Behavior |
|---|---|---|
| `GET /` | Public (static UI shell; API calls require token) | Serves interactive Posture Dashboard HTML (`TIRweb v1.0.0`). |
| `GET /api/health` | Public | Returns `{"status": "ok", "version": "1.0.0", "release_type": "Production"}`. |
| `GET /api/dashboard` | `viewer` | JSON Posture KPIs, API assets, schedules, trends, and findings. |
| `GET /api/findings` | `viewer` | Deduplicated findings list (supports query filters `env`, `severity`, `status`). |
| `POST /api/triage` | `analyst` | Body: `{"uid": "...", "status": "...", "analyst": "...", "justification": "..."}`. |
| `GET /api/asm` | `viewer` | Attack Surface Management summary & asset list. |
| `POST /api/asm` | `analyst` | Register/update an API asset ownership record. |
| `GET /api/schedules` | `viewer` | List configured recurring scan schedules. |
| `POST /api/scans` | `admin` | Trigger scan synchronously (body `<= 10 MiB`; `checklist` restricted inside `rules/`). |
| `POST /api/manual-test` | `analyst` | Execute single controlled HTTP probe and return masked evidence + curl. |
| `GET /api/export/json` | `viewer` | Download full persisted database snapshot as JSON. |
