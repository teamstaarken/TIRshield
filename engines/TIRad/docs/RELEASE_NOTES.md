# TIRad v1.0.0 — Release Notes, Dependency Assessment & Known Limitations

**Release:** `TIRad v1.0.0` (Production-Hardened Standalone Release)  
**Date:** 2026-12-30  
**Status:** Ready for controlled read-only assumed-breach assessments (47/47 tests pass, `--doctor` PASS, 0 guardrail violations, HMAC seals verified)

## 1. Highlights of This Hardening Pass
- **E31 – Evidence Provenance Engine (`tirad/core/provenance.py`):** Hash-chained `provenance_ledger.json`, explicit `source_authority`/`derived_from_families` metadata, and elimination of circular self-corroboration between derived correlation modules (`TIRNET-NTLM-002`) and parent findings.
- **E32 – Scope Enforcement Assurance (`tirad/core/scope_assurance.py`):** Embedded IPv6 (`::ffff:`, 6to4, Teredo) exclusion checks, special-use IP blocking (multicast/unspecified/link-local), DNS pinning & rebinding detection, `AF_INET6` UDP socket support in `services.py`/`snmp.py`, and `scope_assurance_report.json`.
- **E33 – Assessment Consistency Validator (`tirad/core/consistency.py`):** Pre-export fail-closed gate verifying summary counts, 13-field DoD completeness, `AP-xxxx` links, risk-band alignment, freshness-downgrade preservation, coverage math, and unresolved contradictions (`consistency_report.json`).
- **E34 – Secure Import & Parser Framework (`tirad/importers/parsers.py`):** Unified hardening across Nmap, Masscan, and BloodHound importers: XML XXE/PI rejection, per-file & total archive caps, >100× zip-bomb ratio check, POSIX+Windows Zip-Slip guard, symlink-entry rejection, and safe port/IP parsing.
- **E35 – Enterprise Recovery & Reliability (`tirad/core/recovery.py`):** Atomic file writes, verified SQLite `PRAGMA wal_checkpoint(TRUNCATE)` inspecting `(busy, log, checkpointed)`, online `conn.backup()` integrity check, corrupt-DB quarantine/re-init, symlink rejection, and duplicate/size checks in `seal_manifest.json`.
- **Pipeline, Guardrails, Graph, Collector, Vault & Risk Fixes:** Pre-graph + post-risk DoD gates, freshness downgrade preservation, dynamic import/`getattr`/`.ps1` guardrail checks, diamond-DAG pruning + explicit `limits.truncated` reporting, post-validation attack-path weight recomputation, expanded `collect_ad_offline.ps1` (`computers`, `privileged_groups`, `collection_errors`, `.sha256`), `vault_backend_info()` + `CredentialVault.clear()`, `TIRNET-SEG-POL-001` flat-network exposure trigger, and inline 7-factor risk formula display in HTML/PDF reports.
- **Expanded Verification:** Added `tests/test_assurance_e31_e35.py` implementing `TIRAD-201`–`TIRAD-220` (**47/47 tests passing**).

## 2. Dependency & Effort Assessment
| Component | Dependency | Required? | Notes |
|---|---|---|---|
| Core runtime (`tirad/`) | Python 3.10+ stdlib only | Yes | Zero external runtime pip dependencies; zero `TIRtcp` imports |
| Offline AD collector | PowerShell + `.NET ADSI` | Windows domain-joined host only | No RSAT required; read-only |
| PDF Export (`--format pdf`) | `weasyprint` (+ GTK3/Cairo on Windows) | Optional | Gracefully falls back to print-ready `tirad_report.html` |
| Test suite | `pytest` | Dev/QA only | 47 tests execute in ~1 minute |

**Relative Engineering Effort (for ongoing maintenance):**
- Core rule/check additions: Low (plug into `modules/ad` or `modules/network` + `catalog.py`/`compliance.py`)
- New external importer: Low (reuse `importers/parsers.py` E34)
- Enterprise DB/UI extensions: Medium–High (schema migrations + external service wrappers intentionally kept outside standalone core)

## 3. Backward Compatibility & Migration Notes
- All existing CLI flags, JSON/CSV/SARIF/CEF/HTML/PDF outputs, SQLite schema v2 tables, and M21–M30 plugin IDs are **preserved**.
- **Behavioral change (E31):** Single-source offline snapshots no longer inflate parent SMB/LDAP/ADCS findings to `validated` via derived `TIRNET-NTLM-002` correlation. On `examples/sample_lab_snapshot.json`, findings accurately shift from `validated=9, observed=39` to `validated=0, observed=47, inferred=3`. Supply ≥ 2 independent sources to produce `validated`.
- **New output files:** `provenance_ledger.json`, `scope_assurance_report.json`, and `consistency_report.json` are generated alongside existing run artifacts.

## 4. Known Limitations
- Python immutable `str` objects cannot be overwritten in-place in RAM (`CredentialVault.clear()` drops references best-effort).
- Non-Windows hosts lack DPAPI and keep vault credentials in ephemeral process memory only (never persisted to disk).
- `scripts/collect_ad_offline.ps1` does not collect raw `nTSecurityDescriptor` DACL ACEs; provide SharpHound v4/v5 exports or `acls` arrays for full ACL/DCSync-ACL path analysis.
- Optional WeasyPrint emits benign GLib-GIO UWP warnings and a HarfBuzz-Subset deprecation warning on Windows; PDF validity is unaffected.
- Interactive Web UI, MSI installer, and continuous daemon scheduling are outside v1.0.0 standalone CLI scope.
