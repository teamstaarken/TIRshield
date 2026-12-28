# TIRweb Version 1.0.0 — Verified Sample Assessments & Evidence Walkthrough

**Product:** TIRweb (`Version 1.0.0 — Production`)  
**Sample Inputs Directory:** `samples/`  
**Verified Generated Outputs Directory:** `samples/outputs/`

All deliverables under `samples/outputs/` were generated directly by executing `TIRweb 1.0.0` against `samples/` and a controlled local HTTP test server simulating realistic FinTech API misconfigurations (BOLA, BFLA, permissive CORS, GraphQL introspection, and missing security headers).

---

## 1. Sample Input Artifacts (`samples/`)

| File | Purpose |
|---|---|
| `samples/openapi_sample.yaml` | OpenAPI 3.0.3 contract (`GET /orders/{orderId}`, `POST /orders`, `GET /admin/audit-export`) with Bearer JWT security scheme |
| `samples/graphql_sample.graphql` | GraphQL schema exposing sensitive `User.aadhaar_masked` and `admin_export` mutation/query fields |
| `samples/service_sample.proto` | gRPC Protobuf service definition with unary (`GetOrder`) and server-streaming (`StreamAuditEvents`) RPCs |
| `samples/identities_sample.yaml` | Multi-role BOLA/BFLA matrix (`user_alice`, `user_bob`, `manager`, `admin`) |
| `samples/auth_sample.yaml` | Primary HTTP authentication headers / Bearer JWT template |
| `samples/sample_traffic.har` | Sample HTTP Archive (HAR) capture demonstrating passive endpoint discovery |

---

## 2. Step-by-Step Sample Execution Sequence

### Step A — Discover Unified Attack Surface

```bash
tirweb discover \
  --target http://localhost:8080 \
  --spec samples/openapi_sample.yaml \
  --graphql-schema samples/graphql_sample.graphql \
  --proto samples/service_sample.proto \
  --har samples/sample_traffic.har \
  --out samples/outputs/sample_inventory.json
```

**Verified Output (`sample_inventory.json`):** Discovers **9 consolidated endpoints** across REST (`3`), GraphQL (`4`), and gRPC (`2`), tagging authentication requirements and discovery provenance.

---

### Step B — Execute API Assessment & Multi-Format Export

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

**Observed Summary:**
- **14 controls evaluated** under `bfsi_fintech` profile
- **8 controls conclusively assessed**, **23 raw atomic findings** deduplicated into **19 unique persistent findings** inside SQLite
- Critical BOLA (`API-IAM-001`), BFLA (`API-IAM-002`), and malformed JWT acceptance (`API-IAM-003`) flagged automatically with Indian DPDP Rules 2025 Rule 6(1)(b) compliance mapping

---

### Step C — Export Compliance PDF & Interactive Dashboard

```bash
tirweb report \
  --input samples/outputs/sample_scan_report.json \
  --client "Sample FinTech Corp" \
  --out samples/outputs/sample_scan_report.pdf

tirweb asm \
  --db tirweb_sample.db \
  --app OrdersPlatform \
  --api-name FinTechOrdersAPI \
  --env staging \
  --owner PlatformSecTeam \
  --team Payments \
  --exposure public \
  --criticality critical \
  --inventory samples/outputs/sample_inventory.json \
  --out samples/outputs/sample_asm_summary.json

tirweb dashboard \
  --db tirweb_sample.db \
  --out samples/outputs/sample_dashboard.html
```

---

## 3. Output Artifacts Inventory (`samples/outputs/`)

| Output File | Format | Contents |
|---|---|---|
| `sample_inventory.json` | JSON | Consolidated 9-endpoint REST/GraphQL/gRPC API inventory |
| `sample_scan_report.html` | Offline HTML | Executive Web & API Security Compliance Report (`1.0.0 Production`) |
| `sample_scan_report.pdf` | PDF (WeasyPrint) | Printable executive report matching `sample_scan_report.html` |
| `sample_scan_report.json` | JSON | Machine-readable structured findings, metadata, and checklist results |
| `sample_findings.sarif` | SARIF 2.1.0 | IDE / GitHub Code Scanning integration output |
| `sample_findings.csv` | CSV | Spreadsheet-ready tabular finding export |
| `sample_asm_summary.json` | JSON | Attack Surface Management posture metrics (`assets=1`, `endpoints=9`) |
| `sample_dashboard.html` | Interactive HTML | Standalone filterable Posture Dashboard snapshot |
| `sample_env_diff.json` | JSON | Staging vs Production comparison summary |

![Sample Posture Dashboard Screenshot](../../docs/09_Screenshots/01_posture_dashboard.png)
