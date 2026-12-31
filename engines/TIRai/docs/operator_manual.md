# TIRai v1.0.0 — End-User Operator Manual

## 1. Overview

TIRai lets assessment teams run standardized AI security assessments across **NVIDIA Garak**, **Promptfoo**, and **Microsoft PyRIT** without mastering each framework's CLI, schemas, or output formats.

## 2. Quick Verification After Install

```powershell
$env:PYTHONPATH = "src"
python -m tirai version
python -m tirai list-adapters
python scripts\verify_install.py
```

All installed engines should display `available: yes`.

## 3. Standard Operator Workflow (CLI)

### Step 1 — Initialize Database & Schemas
```powershell
python -m tirai export-schemas
python -m tirai init-db
```

### Step 2 — Validate Target Connectivity & Authentication
```powershell
# Using built-in local loopback mock target (zero network traffic):
python -m tirai validate-target --use-mock-target

# Or validate an authorized endpoint:
python -m tirai validate-target --url http://127.0.0.1:11434/v1 --model llama3.2:1b --offline-policy offline_strict
```

### Step 3 — Run End-to-End Governed Demo Assessment
```powershell
python -m tirai demo-run
python -m tirai list-runs
python -m tirai list-artifacts
python -m tirai show-detections
```

### Step 4 — Correlate Duplicates & Score Baseline Risk
```powershell
python -m tirai correlate
python -m tirai findings
```

### Step 5 — Human Review (Tier 3) & Risk Override
```powershell
python -m tirai review-finding --finding-id <ID> --decision confirmed --rationale "Reproduced on authorized staging target"
# For High/Critical confirmed findings, a second distinct reviewer runs the same command to complete dual review:
python -m tirai review-finding --finding-id <ID> --decision confirmed --rationale "Independently verified" --reviewer second_lead --role reviewer

# Optional Lead Assessor risk override (preserves computed baseline):
python -m tirai override-risk --finding-id <ID> --rating high --reason "Internet-facing RAG endpoint"
```

### Step 6 — Generate Standardized TIR Common Reports
```powershell
# Export all 5 offline formats (tir_json, html, sarif, csv, markdown):
python -m tirai generate-report --format all --final
```

### Step 7 — Verify Evidence Vault & Audit Chain Integrity
```powershell
python -m tirai verify-evidence
python -m tirai verify-audit
```

## 4. Operator Web UI & REST API

```powershell
# Loopback-only by default (127.0.0.1:8080). Set TIRAI_API_TOKEN or copy ephemeral session token printed at startup.
python -m tirai serve
```

- **Operator Console:** `http://127.0.0.1:8080/` (zero external CDN requests)
- **Interactive OpenAPI Docs:** `http://127.0.0.1:8080/docs`
- All `/api/v1/*` endpoints (except `/api/v1/health`) require `Authorization: Bearer <token>` and enforce RBAC (`admin`, `lead_assessor`, `assessor`, `reviewer`, `viewer`).

## 5. Offline & Air-Gapped Operations Notes

- `offline_strict`: Permits loopback targets only; rejects cloud-only engine plugins (e.g., Promptfoo `harmful*`, `jailbreak`, `crescendo`, `goat`).
- `local_only`: Permits loopback + explicitly CIDR-allowlisted private lab subnets.
- `approved_egress`: Requires explicit host/CIDR allow rules tied to an active `Authorization`.
- **Promptfoo air-gap note:** Even with `PROMPTFOO_DISABLE_TELEMETRY=1`, enforce OS/container egress firewalling when zero outbound packets are mandated due to Promptfoo's one-time opt-out beacon.
- **PyRIT multi-turn note:** Adaptive executors (`crescendo`, `tap`) require `target.aux_models.adversarial_target_id` pointing to an approved local/authorized model.

## 6. Troubleshooting

- **Garak / PyRIT unavailable:** Confirm `.venvs/garak` / `.venvs/pyrit` exists or set `TIRAI_GARAK_PYTHON` / `TIRAI_PYRIT_PYTHON`.
- **Promptfoo unavailable:** Confirm `npm ci --prefix engines/promptfoo` succeeded or set `TIRAI_PROMPTFOO_BIN`.
- **Preflight blocked (`AuthorizationError` / `ScopeViolationError` / `OfflinePolicyError`):** Inspect audit events via `verify-audit`; check authorization dates, approved engines, budget ceilings, and CIDR allow rules.
- **Evidence integrity failure:** Never modify files inside `.tirai/vault/`. Restore from verified encrypted backup and investigate the `evidence.integrity_failure` audit entry.
