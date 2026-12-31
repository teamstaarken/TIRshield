# TIRad v1.0.0 — End-User Operational Manual

## 1. Overview & Safety Boundaries
**TIRad v1.0.0** is a standalone, strictly read-only, assumed-breach **Internal Network & Active Directory Security Assessment** platform built on pure Python 3.10+ stdlib (optional WeasyPrint PDF export). It **never** dumps credentials, cracks hashes, executes NTLM relays or DCSync, coerces authentication, poisons LLMNR/NBT-NS/IPv6, reads LAPS/GPP password values, or modifies target environments.

## 2. Installation & Health Check
```powershell
python -m pip install --no-deps -e .
python -m tirad --version
python -m tirad --doctor
python -m tirad --check-guardrails
python -m tirad --list-plugins
```
*(Optional PDF export requires `pip install weasyprint` + GTK3/Cairo on Windows; otherwise TIRad gracefully falls back to print-ready `tirad_report.html`.)*

## 3. Scope Configuration & Assurance (`E32`)
Exclusions (`!`, `exclude:`, `deny:`) **always** override allow rules across overlapping CIDRs, IPv4-mapped/6to4/Teredo IPv6 addresses, URLs, and DNS-resolved IPs. Special-use addresses (multicast, unspecified, link-local) are blocked unless explicitly allowlisted, and DNS resolutions are pinned per host to detect rebinding.

```text
# scope.txt
10.10.0.0/16
*.corp.local
!10.10.99.0/24
deny: dc-prod.corp.local
```

Validate without sending packets:
```powershell
python -m tirad --scope-file .\scope.txt --check-targets 10.10.1.10 10.10.99.5 --resolve-dns --evidence-out .\artifacts\scope_audit.json
```

## 4. Collecting Read-Only Data
1. **Offline AD Collector (Windows domain-joined, no RSAT, zero password/LAPS reads):**
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\collect_ad_offline.ps1 -OutputPath .\ad_snapshot.json
   ```
   Emits `ad_snapshot.json` (`schema_version=tirad.ad_snapshot.v1.1` incl. `users`, `computers`, `privileged_groups`, `trusts`, `gpos`, `adcs`, `laps` schema flags, and explicit `collection_errors`) plus `ad_snapshot.json.sha256`.
2. **External Imports (E34-hardened):** `--nmap-xml .\scan.xml`, `--masscan .\masscan.json`, `--bloodhound .\sharphound.zip` (XXE/PI, Zip-Slip, zip-bomb, symlink & size-cap protected).

## 5. Running Assessments & Verifying Seals
```powershell
$env:TIRAD_SEAL_KEY = "<strong-random-key>"
python -m tirad `
  --snapshot .\examples\sample_lab_snapshot.json `
  --baseline-ad .\prev_ad_snapshot.json `
  --baseline-report .\prev_run\tirad_report.json `
  --scope-file .\scope.txt `
  --engagement-id ENG-2026-001 `
  --output .\artifacts\eng_001 `
  --compensating-control edr_monitored `
  --format all,pdf `
  --export-evidence-zip --export-siem `
  --no-live-probes `
  --seal --seal-key-env TIRAD_SEAL_KEY

python -m tirad --verify-seal .\artifacts\eng_001 --seal-key-env TIRAD_SEAL_KEY --require-hmac
```

## 6. Interpreting Results
- **Evidence States (E31 strict independence):** `validated` (≥ 2 truly independent non-derived non-stale sources), `observed` (single direct authoritative read-only source), `inferred` (indirect/derived/conflicted/stale/config-mismatched).
- **Assessment Coverage Score:** Shown separately from Risk `/10`. Low coverage with zero failures always emits a `LOW_COVERAGE_ZERO_FAIL` warning — never interpret unassessed domains as clean.
- **Risk Formula Transparency:** Each HTML/PDF finding card displays the exact 7-factor formula (`CVSS × Zone × Crit × Exp × Path × State × (1 - Ctrl)`), plus `cwe`, `cvss`, `likelihood`, `effort`, `owner_team`, and `references`.
- **Assurance Artifacts:** Always inspect `provenance_ledger.json` (E31), `scope_assurance_report.json` (E32), `consistency_report.json` (E33), `attack_paths.json` (`limits.truncated` flag), and `seal_manifest.json` (`sqlite_checkpoints`).
- **Manual Verification Checklist:** Section 11 lists onsite/procedural controls (`802.1X NAC`, Wi-Fi isolation, PAM, MFA/CA, SIEM alerting, immutable backups, physical security, IR drills).

## 7. Key Output Artifacts
| File | Purpose |
|---|---|
| `tirad_report.html` / `.pdf` | 14-section consulting-grade report (print `@page` CSS; PDF optional) |
| `tirad_report.json`, `.csv`, `.sarif`, `.cef` | Machine-readable canonical exports (formula-safe CSV) |
| `attack_paths.json` & `*.svg` | `TIRAD-M19` paths, `limits`, chokepoints, feasibility & blast radius |
| `provenance_ledger.json` | E31 hash-chained evidence lineage & derived-source tracking |
| `scope_assurance_report.json` | E32 scope invariant & DNS rebinding verification |
| `consistency_report.json` | E33 mathematical & semantic internal consistency check |
| `coverage_report.json` / `benchmark_report.json` | Coverage/blind-spots & CIS/MS/ISO/CERT-In/DPDP matrix |
| `remediation_simulation.json` | Pure in-memory what-if remediation scenarios |
| `privilege_drift_report.json` / `auth_baseline_dashboard.json` | Tier-0 drift & Windows auth baseline |
| `siem/` | Incremental Splunk HEC, Sentinel, Elastic ECS & Syslog RFC 5424 |
| `evidence_manifest.json` / `.zip` | SHA-256 content-addressed redacted evidence bundle |
| `tirad.db` / `seal_manifest.json` | SQLite WAL v2 database & atomic HMAC-SHA256 seal |

## 8. Credential Handling & Recovery
- **DPAPI Portability:** On Windows, credentials in `CredentialVault` use user-scoped DPAPI (`CryptProtectData`). On non-Windows hosts, secrets live strictly in ephemeral process memory and are never written to disk.
- **Database Recovery (`E35`):** `seal_manifest.json` aborts sealing if any SQLite DB cannot checkpoint cleanly (`busy=1`). If a local DB file becomes corrupted, invoke `tirad.core.database.verify_and_recover_db(path)` to quarantine the corrupt DB (`.corrupt.<timestamp>`) and re-initialize schema v2 cleanly.
- **Troubleshooting:** If `--verify-seal` reports duplicate paths, size mismatch, or missing files, confirm no tool edited the sealed output folder post-run and pass the matching `--seal-key-env`.
