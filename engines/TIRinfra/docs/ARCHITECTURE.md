# TIRinfra — Developer Architecture & Self-Security Reference

## 1. Layered Package Architecture

```
cli.py / api/app.py              (Thin presentation layers: Typer CLI, FastAPI + Air-Gapped SPA)
        │
reporting/ + integrations/       (HTML/PDF/XLSX/CSV/JSON + CEF/Ticketing/Webhook)
        │
analysis/                        (Segmentation, Baselines, Risk, Attack Paths, Drift, Remediation)
        │
engine/                          (SafetyController, CheckpointManager, AssessmentOrchestrator)
        │
protocols/ + configs/ + plugins/ + discovery/
        │
importers/ + classification/ + intel/
        │
core/                            (Models, Enums, Redaction, Security, Vault, Scope, Audit, Config, DB)
```

Dependencies strictly point downward — no circular engine imports, zero duplicated protocol logic.

## 2. Temporal SQLite WAL Data Model (`core/db.py`)

Single authoritative store (`tirinfra.db`) in WAL mode with foreign keys enabled:
- `engagements`: Client metadata, RoE authorization ref, scope SHA-256 digest.
- `assets`: Canonical asset record + serialized `ServiceRecord[]` and `config_facts`.
- `asset_snapshots`: Point-in-time snapshots powering drift comparison (`M16`).
- `findings`: Deterministic SHA-256 `fingerprint` prevents duplicate rows across re-runs and automatically reopens `Closed` findings when they reappear (regression detection).
- `retest_history`: Append-only finding lifecycle transitions with evidence SHA-256 hashes.
- `exceptions`: Time-bounded `Risk Accepted` records with mandatory expiry dates.
- `flows`, `segmentation_violations`, `attack_paths`: Inter-VLAN reachability evidence and correlation outputs.
- `check_executions`, `checkpoints`: Per-check telemetry, standardized skip reasons, and `--resume` state.
- `audit_log`: Hash-chained (`prev_hash` → SHA-256 `event_hash`) tamper-evident event ledger.
- `intel_packages`: Installed signed offline intelligence packs with active version pointer for rollback.
- `api_keys`: SHA-256 hashed RBAC API keys (`viewer`, `analyst`, `lead`, `admin`).

## 3. Mandatory Safety & Self-Security Controls

| Threat | Control Implemented |
|---|---|
| Out-of-scope / accidental target probing | `core/scope.py` default-deny RoE gate; exclusions unconditionally override allowlists; UTC time window & SHA-256 digest checks |
| Disrupting OT/ICS/BMS/medical/biometric devices | Automatic `OT_SAFETY_PORTS` tagging (`102, 104, 502, 2404, 2575, 4840, 20000, 44818, 47808`) forces strict passive-only; `PROHIBITED_SAFETY_ACTIONS` blocklist |
| Credential leakage in DB/logs/reports | `core/redaction.py` scrubs PEM keys, Authorization/Cookie headers, SNMP communities, passwords, tokens before persistence |
| Account lockouts on client devices | Zero built-in password wordlists; `CredentialVault` enforces `max_attempts=1` per `(ref_id, target_ip)` |
| XXE / Billion Laughs on XML imports | `defusedxml` via `core/security.py:parse_xml_safely` |
| CSV / Excel formula injection | `sanitize_spreadsheet_cell()` neutralizes leading `= + - @ \t \r` |
| Path traversal / Zip Slip | `safe_resolve_child()`, strict identifier regex, and bundle member path checks |
| Malicious / downgraded offline intel packs | Ed25519 signature verification + SHA-256 file manifest + anti-downgrade version check + atomic staging swap |
| Dashboard XSS / CSRF / unauthorized mutation | Jinja2 `autoescape=True`, DOM `textContent` (no `innerHTML`), strict CSP header, loopback default bind, fail-closed `X-API-Key` RBAC on mutation endpoints |
| Tampered audit trail | SHA-256 hash-chained `audit_log` verifiable via `tirinfra audit verify` |

## 4. Risk Formula (`analysis/risk.py`)

```text
score = clamp(0, 10,
    (cvss_or_base + kev_boost + epss_boost)
    * zone_exposure_multiplier
    * asset_criticality_multiplier
    * physical_safety_multiplier
    * confidence_tier_weight
)
```

Confidence weights ensure unverified version strings (`0.78`) and unverified vendor matches (`0.60`) never inflate above confirmed vulnerabilities (`1.00`) or observed configuration weaknesses (`0.95`).
