# TIRweb Version 1.0.0 — Practical Analyst Training Labs (§15.3)

**Product:** TIRweb (`Version 1.0.0 — Production`)  
**Goal:** Enable a working-level cybersecurity analyst without programming experience to independently execute end-to-end assessments using authorized test environments and `samples/`.

> **Safety Rule:** Always execute training labs strictly against local or explicitly authorized staging instances (`--env staging` or offline `--dry-run`).

---

## Exercise 1: Environment Check & Starter Template Generation
**Objective:** Verify installation, validate YAML rulesets, and scaffold editable templates.

```bash
tirweb --version
tirweb doctor
tirweb validate --checklist rules/tirweb_wstg_v42_full.yaml
tirweb validate --checklist rules/tirweb_api_v1.yaml
tirweb init-config --out-dir ./training_lab_configs
```
**Expected Pass Criteria:** `Version: 1.0.0`, HTTPx probe suite `READY`, all checklists valid (`99` WSTG web checks, `14` API checks), and 4 YAML templates generated under `./training_lab_configs`.

---

## Exercise 2: Web Application Assessment (OWASP WSTG v4.2 + Compliance)
**Objective:** Run a Mode 2 (`safe_active`) Web Assessment covering TLS, Security Headers, CORS, Cookie flags, Error disclosure, and Indian CERT-In/DPDP mappings.

```bash
tirweb scan \
  --target https://demo.testfire.net \
  --checklist rules/tirweb_wstg_v42_full.yaml \
  --client "Training Demo Corp" \
  --profile core \
  --mode safe_active \
  --dry-run \
  --out ./lab_web_audit.html
```
*(Remove `--dry-run` only when authorized against a live lab target such as local OWASP Juice Shop or authorized staging.)*

---

## Exercise 3: OpenAPI Discovery + REST API Assessment
**Objective:** Ingest `samples/openapi_sample.yaml` and execute a structured API assessment.

1. Run discovery first to inspect endpoints before scanning:
   ```bash
   tirweb discover \
     --target http://localhost:8080 \
     --spec samples/openapi_sample.yaml \
     --out ./lab_inventory.json
   ```
2. Save your scan preset with `--save-profile`:
   ```bash
   tirweb scan \
     --target http://localhost:8080 \
     --checklist rules/tirweb_api_v1.yaml \
     --client "Training FinTech" \
     --spec samples/openapi_sample.yaml \
     --mode safe_active \
     --save-profile training_rest \
     --dry-run \
     --out ./lab_api_report.html
   ```
3. Verify saved profile appears via `tirweb profile`.

---

## Exercise 4: GraphQL Security Assessment
**Objective:** Inspect GraphQL schema exposure, introspection, query depth limits, and alias batching.

```bash
tirweb discover \
  --target http://localhost:8080 \
  --graphql-schema samples/graphql_sample.graphql \
  --out ./lab_graphql_inventory.json
```
Review `lab_graphql_inventory.json` and pass `--graphql-schema samples/graphql_sample.graphql` during `tirweb scan` so `API-INF-003` executes GraphQL-specific security probes.

---

## Exercise 5: Multi-Identity Authorization (BOLA / BFLA) & Authentication Testing
**Objective:** Test horizontal (BOLA) and vertical (BFLA) authorization isolation across users.

1. Edit `./training_lab_configs/identities_sample.yaml` with valid lab tokens for `user_alice`, `user_bob`, and `admin`.
2. Run:
   ```bash
   tirweb scan \
     --target http://localhost:8080 \
     --checklist rules/tirweb_api_v1.yaml \
     --client "AuthZ Lab" \
     --spec samples/openapi_sample.yaml \
     --identities ./training_lab_configs/identities_sample.yaml \
     --db ./training.db \
     --out ./lab_authz_report.html \
     --json-out ./lab_authz_report.json
   ```
3. Inspect findings in CLI via `tirweb triage --db ./training.db`.

---

## Exercise 6: Mode 4 Manual Validation, Evidence Collection & Final Report
**Objective:** Manually re-verify one endpoint, record redacted reproduction evidence (`curl`), update triage status, and export final executive PDF & Dashboard.

```bash
# Single controlled endpoint probe with masked headers & curl repro
tirweb manual-test --target http://localhost:8080 --endpoint /orders/ORD-101 --method GET

# Triage a confirmed finding
tirweb triage --db ./training.db --uid <16_CHAR_UID> --status CONFIRMED --analyst "Trainee01"

# Generate PDF & Dashboard deliverables
tirweb report --input ./lab_authz_report.json --client "AuthZ Lab" --out ./lab_final_report.pdf
tirweb dashboard --db ./training.db --out ./lab_posture_dashboard.html
```
