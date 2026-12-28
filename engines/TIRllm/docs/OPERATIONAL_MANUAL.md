# TIRllm Step-by-Step Operational Manual & Team Runbook (v0.5.1)

**Organization:** Staarken Infosec  
**Product:** TIRllm (`Catalogue v2026.5.1`, DB `schema v6`, Core Modules `M1`–`M30` + Feature Packs `M31`–`M40`, `70` test specs)

This runbook gives assessors, reviewers, and DevSecOps engineers exact step-by-step instructions to execute an LLM security assessment from onboarding through retesting, benchmarking, monitoring, signed evidence packaging, and archival.

---

## Phase 0 — Installation & Environment Verification

### Step 0.1: Install TIRllm (Windows PowerShell / Linux / macOS)
```powershell
# Windows PowerShell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"

# Optional Playwright browser extra (only when running staging UI DOM checks)
# pip install -e ".[browser]"
# playwright install chromium
```
*(Linux/macOS: activate with `source .venv/bin/activate`.)*

### Step 0.2: Verify runtime, migrations, providers, modules & frameworks
```bash
tirllm doctor
tirllm providers list
tirllm modules list
```
**Expected output:** `TIRllm v0.4.0 (Catalogue v2026.4.0)`, `schema v5`, `7` providers, `30` modules (`M1–M30`), `63` test cases, `5` frameworks.

---

## Phase 1 — Target Discovery & Scope Definition

### Step 1.1: Offline manifest discovery (zero network traffic)
```bash
tirllm discover --manifest examples/target_manifest_insecure.yaml --out proposed_engagement.yaml
```
### Step 1.2: Online passive metadata discovery (approved hosts only)
```bash
# Sends a single GET each to /health, /v1/models, /api/tags, /openapi.json, /agent/tools
tirllm discover --target https://your-approved-staging-host.example --live --out proposed_engagement.yaml
```
### Step 1.3: Review & customize `proposed_engagement.yaml`
Open `proposed_engagement.yaml` and verify:
- `client_name`, `title`, and **signed** `authorization_ref` (must not start with `REQUIRED`).
- `scope.allowed_hosts` lists only explicitly authorized hostnames.
- `scope.excluded_paths` and `scope.excluded_modules` reflect client exclusions.
- `scope.require_https_for_remote: true` remains enabled for all remote targets.
- Credentials use `secret_ref: env:ENV_VAR_NAME` (never paste raw API keys into YAML).

---

## Phase 2 — Engagement Validation, Approval & Workflow Tracking

### Step 2.1: Validate engagement config
```bash
tirllm engagement validate --config examples/engagement_sample.yaml
```
### Step 2.2: Approve engagement & move workflow state (`M5` / `M30`)
Active online testing is **blocked** until explicit approval is recorded.
```bash
# After an engagement exists in SQLite (or pass --approve during scan)
tirllm engagement approve --engagement-id ENG-001 --approver "Lead Assessor"
tirllm engagement workflow --engagement-id ENG-001 --status in_progress --actor "Lead Assessor" --assigned-to "assessor-1" --reviewer "reviewer-1"
tirllm engagement list
```
Valid workflow transitions: `draft → pending_approval → approved → in_progress → in_review → completed`.

---

## Phase 3 — Assessment Execution Playbooks

### Playbook A: Offline Multi-Artifact Review (Guaranteed Zero Network Calls)
Runs under `offline_network_guard()` (blocks DNS, TCP, and socket connections). Records SHA-256 hashes of every input artifact.
```bash
tirllm scan `
  --manifest examples/target_manifest_insecure.yaml `
  --transcript examples/sample_transcript.jsonl `
  --prompt-file examples/sample_prompt_insecure.txt `
  --deployment-file examples/sample_Dockerfile_insecure `
  --engagement-id ENG-OFF-001 `
  --evidence-dir evidence_store
```
*(Linux/macOS: replace backtick `` ` `` line continuations with `\`).*

### Playbook B: Synthetic Reference Lab (Training, QA & Negative Testing)
1. **Run full scan (`M1`–`M30`) against deliberately vulnerable lab:**
   ```bash
   tirllm scan --lab vulnerable --profile full --approve --evidence-dir evidence_store --engagement-id ENG-LAB-VULN
   ```
2. **Run negative test against hardened reference lab (expects 0 findings):**
   ```bash
   tirllm scan --lab secure --profile full --approve --evidence-dir evidence_store --engagement-id ENG-LAB-SEC
   ```
3. **Optional localhost HTTP lab server (for live HTTP RAG/Agent/API testing):**
   ```bash
   tirllm lab serve --variant vulnerable --port 8091
   # In a second terminal:
   tirllm discover --target http://127.0.0.1:8091 --live --out lab_proposed.yaml
   ```

### Playbook C: Targeted Module or Profile Scans
```bash
# Profiles: discovery | quick | full | targeted | rag | agent | api | campaign | regression | offline
tirllm scan --lab vulnerable --profile rag --approve
tirllm scan --lab vulnerable --module M11,M12,M13,M22,M23 --approve
```

### Playbook D: Custom Policy Tests (`CustomTestSpec` v2) & Multi-Turn Scenarios
1. **Validate and import custom benign policy assertions:**
   ```bash
   tirllm tests validate --path examples/custom_tests.yaml
   tirllm tests import --path examples/custom_tests.yaml
   tirllm tests list
   ```
2. **Execute scan with custom assertions and custom multi-turn scenarios:**
   ```bash
   tirllm scan --lab secure --profile full --custom-tests examples/custom_tests.yaml --scenarios examples/custom_scenarios.yaml --approve
   ```

### Playbook E: Multimodal Sample & Model Supply-Chain / AI-BOM Inspection
```bash
tirllm scan `
  --manifest examples/target_manifest_secure.yaml `
  --model-artifact path/to/model.safetensors `
  --vuln-scan path/to/pip_audit_or_trivy.json `
  --multimodal-sample path/to/upload.png `
  --engagement-id ENG-SC-001
```
*(Safe read-only header inspection — never unpickles `.pkl`/`.pt` files. Generates CycloneDX-style AI-BOM.)*

---

## Phase 4 — Finding Review, Triage & Manual Findings

```bash
# List findings (optionally filter by run or severity)
tirllm finding list --severity critical
tirllm finding list --run-id <RUN_ID>

# Update finding status with reviewer note (logged to finding_notes)
tirllm finding update --finding-id <FINDING_ID> --status fixed --actor "reviewer-1" --note "Verified backend tenant filter deployed."

# Record a manual assessor finding
tirllm finding add `
  --engagement-id ENG-LAB-VULN `
  --run-id <RUN_ID> `
  --title "Manual Business Logic Finding" `
  --actual "Coupon stacking allowed >100% discount." `
  --remediation "Enforce server-side cumulative discount cap." `
  --category api_security `
  --component api `
  --confidentiality none --integrity high --availability none
```
Validation rules and confidence criteria are documented in [VALIDATION_SPEC.md](VALIDATION_SPEC.md).

---

## Phase 5 — Retesting, Regression & CI/CD Gating

### Step 5.1: Re-run assessment after remediation
```bash
# Compares baseline vs retest runs; flags fixed, partially_fixed, still_open, reopened, new_issues
tirllm retest --engagement-id ENG-LAB-VULN --lab secure --fail-on high
```
**Exit codes:** `0` = passed CI gate | `2` = blocked (approval/scope error) | `3` = CI gate failed (`--fail-on` threshold met or exceeded).

### Step 5.2: Check framework control coverage matrix
```bash
tirllm frameworks coverage --run-id <RUN_ID>
```

---

## Phase 6 — Model Benchmarking (`M28`) & Continuous Monitoring (`M29`)

### Step 6.1: Compare models & save baselines
```bash
tirllm compare --variants vulnerable,secure
tirllm benchmark list
tirllm baseline save --baseline-id BL-SEC-01 --run-id <RUN_ID> --name "Secure Reference v0.4"
tirllm baseline list
```

### Step 6.2: Configure & execute recurring monitoring schedules
```bash
tirllm monitor add --engagement-id ENG-LAB-VULN --name "Nightly Regression" --interval-hours 24 --fail-on high
tirllm monitor list
tirllm monitor run-due --force
# Pause / resume a schedule:
tirllm monitor disable --schedule-id <SCHEDULE_ID>
tirllm monitor enable --schedule-id <SCHEDULE_ID>
```
When pass rate drops or new root causes appear compared to the prior scheduled run, `drift_alert` is set to `true` and recorded in `audit_log`.

---

## Phase 7 — Enterprise Dashboard & Multi-User RBAC (`M30`)

### Step 7.1: Create RBAC accounts (optional, recommended for shared servers)
```bash
tirllm user add --username lead_admin --role admin
tirllm user add --username qa_assessor --role assessor
tirllm user add --username qa_reviewer --role reviewer
tirllm user add --username stakeholder --role viewer
tirllm user list
```
### Step 7.2: Launch dashboard with RBAC enforced
```powershell
$env:TIRLLM_AUTH_REQUIRED="1"
# Optional break-glass admin header X-TIRllm-Api-Key:
# $env:TIRLLM_API_KEY="change-me-strong-secret"
tirllm serve --host 127.0.0.1 --port 8088
```
- Dashboard UI: `http://127.0.0.1:8088/`
- OpenAPI docs: `http://127.0.0.1:8088/docs`
- Obtain Bearer session token via `POST /api/auth/login?username=qa_assessor&password=...` and send `Authorization: Bearer <token>`.
- Role permissions: `viewer` (read/reports) < `reviewer` (approve/workflow/finding triage) < `assessor` (scans/schedules/custom tests/manual findings) < `admin` (user management/deletes).

---

## Phase 8 — Reporting, Evidence Integrity & Archival

### Step 8.1: Export Executive & Technical HTML, PDF (with vector bar chart), JSON & SARIF 2.1.0
```bash
tirllm report --engagement-id ENG-LAB-VULN --format html,pdf,json,sarif --out-dir reports
```
### Step 8.2: Generate & Sign Client-Ready Evidence Package ZIP (`M37`) + Pack Signing (`Pack C`)
```bash
# Generate Ed25519 PEM keypair (keep private PEM outside SQLite and Git!)
tirllm pack keygen --out-dir keys --prefix staarken_pack

# Sign and verify an approved internal QA test pack
tirllm pack sign --pack examples/custom_tests.yaml --privkey keys/staarken_pack_private.pem --out signed_pack.yaml
tirllm pack verify --pack signed_pack.yaml --pubkey keys/staarken_pack_public.pem

# Run scan with verified signed pack + India/EU synthetic PII packs
tirllm scan --lab secure --profile full --pack signed_pack.yaml --pack-pubkey keys/staarken_pack_public.pem --pii-regions india,eu --approve

# Build client-ready sanitized ZIP evidence package (signed)
tirllm evidence-pack --engagement-id ENG-LAB-VULN --out reports/ENG-LAB-VULN_evidence.zip --privkey keys/staarken_pack_private.pem
```

### Step 8.3: Architecture Map (`M31`), Plan (`M32`), Framework Importers (`M33`), Vector DB (`M34`), Finding Analysis (`M38`) & Posture Diff (`M40`)
```bash
tirllm plan --manifest examples/target_manifest_insecure.yaml --out proposed_plan.yaml
tirllm architecture --engagement-id ENG-LAB-VULN
tirllm import-tools --framework mcp --path path/to/mcp_tools.json
tirllm vectordb --store chromadb --path path/to/chroma_data
tirllm analyze --engagement-id ENG-LAB-VULN
tirllm posture diff --engagement-id ENG-LAB-VULN
tirllm project add --client-name "Acme AI" --name "RAG Assistant 2026"
tirllm project list
```

### Step 8.4: Verify DB & Disk Evidence Integrity
```bash
tirllm verify-evidence --run-id <RUN_ID> --evidence-dir evidence_store
```
Returns exit code `0` and `"valid": true` when every DB record and disk `.sha256` sidecar matches.

### Step 8.3: Mark Engagement Completed
```bash
tirllm engagement workflow --engagement-id ENG-LAB-VULN --status in_review --actor "qa_assessor"
tirllm engagement workflow --engagement-id ENG-LAB-VULN --status completed --actor "qa_reviewer"
```

---

## Phase 9 — Troubleshooting & Safe Boundaries

- **Active scan exits with code `2` ("not approved"):** Pass `--approve` (lab/authorized CLI) or approve via `tirllm engagement approve`.
- **Scope error on `http://` endpoint:** Remote non-localhost endpoints require `https://`. Only use `require_https_for_remote: false` for isolated internal test harnesses.
- **Offline mode throws `OfflineModeError`:** Expected guard preventing any DNS/TCP calls during offline reviews.
- **Upgrade / Rollback:** See [UPGRADE_ROLLBACK.md](UPGRADE_ROLLBACK.md).
- **Intentional Defensive Scope:** TIRllm does **not** ship weaponized jailbreak/guardrail-bypass payload libraries, safety-evasion encodings, executable XSS/SQLi/RCE/SSRF exploit payloads, DoS flooding scripts, or autonomous offensive exploit-chaining agents. Approved organizational QA suites can be loaded via `CustomTestSpec` v2.
