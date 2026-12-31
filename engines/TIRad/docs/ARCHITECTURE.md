# TIRad v1.0.0 — System Architecture

**Product:** TIRad v1.0.0 (Standalone Assumed-Breach Internal Network & Active Directory Security Assessment Platform)  
**Package:** `c:\Users\ADMIN\Documents\TIRad\tirad\` (`python -m tirad`)  
**Runtime:** Pure Python 3.10+ standard library (**zero** `TIRtcp` imports; optional PDF via WeasyPrint)  
**Mode:** Strictly read-only, assumed-breach posture assessment & graph correlation

## 1. End-to-End Architecture

```mermaid
flowchart TD
    CLI["CLI (tirad/cli.py)"] --> GR["Guardrails GR-001..GR-007 + AST/.ps1 (core/guardrails.py)"]
    GR --> SC["ScopeEngine + E32 Assurance (core/scope.py, core/scope_assurance.py)"]
    SC --> IMP["E34 Secure Importers (importers/parsers, nmap, masscan, bloodhound)"]
    SC --> AD["AD Modules (ldap, kerberos, acl, posture, adcs, gpo, laps, trusts, drift, lifecycle, hybrid, auth_baseline)"]
    SC --> NET["Network Modules (discovery, smb, tls, ntlm, services, protocols, dns, snmp, ipv6, segmentation, assets, endpoints)"]
    IMP --> AD
    IMP --> NET
    AD --> CORR["Identity Correlation (graph/correlation.py)"]
    NET --> CORR
    CORR --> CAT["Redaction + 13-Field Catalog + Compliance + Pre-Graph DoD"]
    CAT --> FR["Freshness TTL (core/freshness.py) + E31 Provenance (core/provenance.py)"]
    FR --> VAL["Validation Engine (core/validation.py: validated / observed / inferred)"]
    VAL --> M19["TIRAD-M19 Attack Paths + Feasibility + Blast + Simulator (graph/)"]
    M19 --> RISK["7-Factor Business Risk (core/risk.py)"]
    RISK --> E33["E33 Consistency Gate (core/consistency.py)"]
    E33 --> E35["E35 Atomic Exports + Evidence Repo + Verified WAL SQLite v2 + HMAC Seal"]
```

## 2. Core Design Guarantees
1. **Safety Guardrails (`GR-001`–`GR-007`):** Runtime checks (`assert_capability_allowed`) plus AST audit catching prohibited imports, calls, `def`s, dynamic `__import__`/`import_module`, literal `getattr` lookups, and PowerShell `.ps1` violations (`msLAPS-Password` reads).
2. **Centralized Fail-Closed Scope (`E32`):** All active probes call `guard_network_target(host, scope, require_scope=True)`, normalize IPv4-mapped/6to4/Teredo IPv6, block unspecified/multicast/link-local unless allowlisted, enforce `deny > allow`, pin DNS resolutions to catch rebinding, and connect strictly to validated IP literals (`AF_INET`/`AF_INET6`).
3. **Evidence Independence & Provenance (`E31`):** Tracks `source_authority`, `collector_id`, `source_family`, and `derived_from_families` in a SHA-256 hash-chained `provenance_ledger.json`. Derived correlation families (`ntlm_correlation`, `identity_correlation`) cannot circularly promote parent findings to `validated`.
4. **Bounded Attack-Path Correlation (`TIRAD-M19`):** Non-starving global BFS with cycle protection, `(start, node)` shortest-depth diamond pruning, `max_expansions` / `max_queue_size` / `max_seconds` bounds, explicit `limits.truncated` reporting, post-validation weight/chokepoint recomputation, 5-state feasibility, enhanced blast radius, and pure in-memory what-if simulation.
5. **Secure Import Framework (`E34`):** Shared `importers/parsers.py` enforcing XML XXE/PI rejection, per-file and total archive caps, >100× compression-ratio zip-bomb guards, POSIX+Windows Zip-Slip blocking, symlink-entry rejection, and safe port/IP parsing across Nmap, Masscan, and SharpHound v4/v5.
6. **Reliability & Integrity (`E35`):** Same-directory temp + `os.replace()` atomic writes, verified SQLite `PRAGMA wal_checkpoint(TRUNCATE)` inspecting `(busy, log, checkpointed)`, online `conn.backup()` with `PRAGMA integrity_check`, corrupt DB quarantine/re-initialization, and strict `seal_manifest.json` verification (HMAC-SHA256, duplicate path & size-mismatch rejection, symlink blocking).
7. **Consistency Validation (`E33`):** Validates summary counts, 13-field DoD completeness, dangling `AP-xxxx` refs, risk-band alignment, zero risk on non-Fail findings, freshness-downgrade preservation, coverage math, and unresolved duplicate-status conflicts prior to export.
8. **DPAPI Portability (`core/vault.py`):** Uses Windows `CryptProtectData`/`CryptUnprotectData` (with optional entropy) where available; on non-Windows hosts holds secrets strictly in ephemeral process memory (never written to disk) and allows disabling fallback via `allow_plaintext_fallback=False`. `CredentialVault.clear()` drops stored references.

## 3. Standalone Directory Structure
```text
tirad/
├── __init__.py, __main__.py, cli.py, engine.py
├── core/         # schema, catalog, scope, scope_assurance (E32), guardrails, vault,
│                 # database, recovery (E35), evidence, provenance (E31), freshness,
│                 # validation, consistency (E33), risk, compliance, benchmarks,
│                 # coverage, baseline, plugins, doctor, telemetry
├── importers/    # parsers (E34), nmap, masscan, bloodhound
├── modules/
│   ├── ad/       # runner, ldap, kerberos, acl, posture, adcs, gpo, laps,
│   │             # trusts, drift, lifecycle, hybrid, auth_baseline, collector
│   └── network/  # runner, discovery, smb, tls, ntlm, services, protocols,
│                 # dns, snmp, ipv6, segmentation, assets, endpoints
├── graph/        # attack_paths, feasibility, correlation, simulator
├── integrations/ # siem (Splunk HEC, Sentinel, Elastic ECS, Syslog RFC 5424, webhook)
└── reporting/    # exporter (HTML/PDF CSS, JSON, CSV, SARIF, CEF, atomic HMAC seal), narrative, pdf
```

## 4. Zone Taxonomy
First-class business zones aligned identically across `core/risk.py`, `graph/attack_paths.py`, `modules/network/discovery.py`, and `modules/network/segmentation.py`:
- **Critical / Protected:** `tier0`, `cloud_tier0`, `backup`, `virtualization`, `payment_zone`, `finance`, `database`, `crown_jewel`, `erp`, `management_plane`
- **External / User:** `external_trust`, `server_zone`, `dmz`, `corp_user`
