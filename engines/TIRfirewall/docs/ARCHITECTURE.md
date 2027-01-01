# TIRfirewall v1.0.0 — Architecture & Trust Boundaries

TIRfirewall is a **modular monolith** aligned with the Staarken Infosec TIR Security Assessment Ecosystem.  
Minimum supported runtime: **Python 3.11+** (Python 3.10 reached EOL in October 2026).

## 1. End-to-End Processing Pipeline

```mermaid
flowchart TD
    subgraph T1["Trust Boundary 1: Untrusted Input"]
        IN["Config Upload / Archive (.zip/.tar)"]
    end

    subgraph T2["Trust Boundary 2: Local Ingestion & Isolation"]
        SEC["Safe I/O (defusedxml, safe YAML, zip-slip & nested archive block, size caps)"]
        VAULT["Encrypted-by-Default Raw Vault (Fernet AES-128-CBC+HMAC, vault.key 0o600)"]
        RED["Pre-Redaction Metadata Extractor + Secret Redactor"]
    end

    subgraph T3["Trust Boundary 3: Deterministic Assessment Core"]
        DET["Vendor Detection & Adapter Registry (29 entries)"]
        NORM["NormalizedFirewallConfig (Pydantic v2)"]
        M25["M25 Readiness & Parser Coverage"]
        ENG["Security Engines: RB-001..042, M26 NAT, M08/M27 Admin, M09 VPN, M10 Seg, M11 Log, M14/M34 HA, WAF, Cloud"]
        INTEL["M12 Firmware + M13 Offline CVE/EPSS/KEV Store (Ed25519 Signed Bundles)"]
        AP["M33 Attack-Path Graph (3 states) & M28 Attack Surface"]
        DRIFT["Semantic Drift & Finding-Level Retest (M18)"]
        CIS["M07 CIS-Aligned Benchmark Engine (independent of risk score; S-07 NOT ASSESSED)"]
        RISK["M15/M31 Risk & Correlation Engine (CVSS != Internal 0-100; no double counting)"]
        M30["M30 Baseline Profiles"]
        QG["M32 Report Quality Gate"]
    end

    subgraph T4["Trust Boundary 4: Persistence & Deliverables"]
        DB["SQLite WAL (schema v4) + Ed25519 Audit Checkpoints"]
        EV["Evidence Vault (SHA-256)"]
        OUT["PDF / Excel / HTML / JSON (tirfirewall.export.v1) / CSV"]
        DASH["Optional Read-Only Dashboard (Token REQUIRED; TLS REQUIRED off-loopback)"]
    end

    IN --> SEC
    SEC --> VAULT
    SEC --> RED --> DET --> NORM
    NORM --> M25
    NORM --> ENG
    NORM --> INTEL
    NORM --> AP
    NORM --> DRIFT
    NORM --> CIS
    M25 --> CIS
    ENG --> RISK
    INTEL --> RISK
    AP --> RISK
    M30 --> QG
    RISK --> QG
    CIS --> QG
    DRIFT --> OUT
    AP --> OUT
    QG --> OUT
    RISK --> DB
    RISK --> EV
    DB --> DASH
```

Note the two corrected flows:
- **CIS Benchmark Engine (`M07`)** evaluates directly from `NormalizedFirewallConfig`, detected violations, and `ParserCoverageReport` (`S-07`), completely **independent** of numerical risk scores.
- **Attack Paths (`M33`) & Drift (`M18`)** feed directly into Risk/Correlation (`M15`/`M31`), Retest, and Client Reports (`M19`).
- **Live collection**: `ReadOnlyHttpConnector` and `ReadOnlySSHConnector` (`tirfirewall/integrations/connectors.py`) are invoked via `tirfirewall collect` (`M37`), which defaults to **dry-run** and requires `--execute`, written authorization reference, active approval window, target scope allowlist, HTTP read-only verbs, TLS verification on by default, SSH `RejectPolicy` host-key verification, and read-only command allowlists. Passwords are read solely from `TIRFIREWALL_DEVICE_PASSWORD`.

## 2. Canonical Module Table (`M01–M59`)

| ID | Module | Primary Location |
|----|--------|------------------|
| M01 | Core Platform & CLI | `tirfirewall/core/`, `tirfirewall/cli/main.py` |
| M02 | Engagement Manager | `tirfirewall/engagement/manager.py` |
| M03 | Vendor Detection | `tirfirewall/adapters/registry.py` |
| M04 | Vendor Adapter Framework | `tirfirewall/adapters/base.py`, `tirfirewall/adapters/*` |
| M05 | Configuration Ingestion | `tirfirewall/core/orchestrator.py` |
| M06 | Rulebase Analysis & Optimization | `tirfirewall/engines/rulebase/` |
| M07 | CIS Benchmark Engine | `tirfirewall/engines/cis/` |
| M08 | Administrative Security | `tirfirewall/engines/admin/` |
| M09 | VPN Security Engine | `tirfirewall/engines/vpn/` |
| M10 | Segmentation Engine | `tirfirewall/engines/segmentation/` |
| M11 | Logging & Monitoring | `tirfirewall/engines/logging/` |
| M12 | Firmware Intelligence | `tirfirewall/engines/firmware/` |
| M13 | Vulnerability Intelligence | `tirfirewall/engines/vulnerability/`, `tirfirewall/intelligence/` |
| M14 | HA & Backup Assessment | `tirfirewall/engines/ha_backup/` |
| M15 | Risk & Correlation Engine | `tirfirewall/engines/risk/` |
| M16 | Evidence Management | `tirfirewall/evidence/` |
| M17 | Remediation Engine | `tirfirewall/remediation/` |
| M18 | Retest & Drift Engine | `tirfirewall/retest/`, `tirfirewall/engines/drift/` |
| M19 | Reporting Engine | `tirfirewall/reporting/` |
| M20 | Dashboard & History | `tirfirewall/dashboard/` |
| M21 | Cloud Firewall Engine | `tirfirewall/engines/cloud/`, `tirfirewall/adapters/cloud/` |
| M22 | Manual Assessment Engine | `tirfirewall/engines/manual/` |
| M23 | API & Integration | `tirfirewall/integrations/` |
| M24 | Security & Audit Controls | `tirfirewall/security/` |
| M25 | Configuration Readiness & Parser Coverage | `tirfirewall/engines/readiness/` |
| M26 | NAT Security Engine | `tirfirewall/engines/nat/` |
| M27 | Identity & Access Correlation | `tirfirewall/engines/admin/` |
| M28 | Attack Surface Engine | `tirfirewall/engines/attack_surface/` |
| M29 | Policy Simulation Engine | `tirfirewall/engines/simulation/` |
| M30 | Security Baseline Engine | `tirfirewall/engines/baseline/` |
| M31 | Finding Correlation Engine | `tirfirewall/engines/risk/` |
| M32 | Assessment Quality Gate Engine | `tirfirewall/engines/quality/` |
| M33 | Network Path Verification | `tirfirewall/engines/attack_path/` |
| M34 | Recovery Readiness Engine | `tirfirewall/engines/ha_backup/` |
| M35 | Guided Assessment Engine | `tirfirewall/engines/guided/` |
| M36 | Unified Policy Repository | `tirfirewall/engines/policy_repo/` |
| M37 | Secure Device Collection | `tirfirewall/engines/collection/` |
| M38 | Configuration Change Monitoring | `tirfirewall/engines/policy_repo/` (`change_events`) |
| M39 | Normalized Policy Intelligence | `tirfirewall/engines/policy_intel/` |
| M40 | Advanced Policy Search (PQL) | `tirfirewall/engines/policy_search/` |
| M41 | Rule Ownership Intelligence | `tirfirewall/engines/ownership/` |
| M42 | Rule Recertification | `tirfirewall/engines/recertification/` |
| M43 | Policy Optimization Workbench | `tirfirewall/engines/optimization/` |
| M44 | Pre-change Risk Analysis | `tirfirewall/engines/prechange/` |
| M45 | Enterprise Workflow Integration (ITSM) | `tirfirewall/integrations/itsm.py` |
| M46 | Dynamic Network Topology | `tirfirewall/engines/topology/engine.py` |
| M47 | Multi-Hop Path Analysis | `tirfirewall/engines/topology/path_calc.py` |
| M48 | Routing and NAT Intelligence | `tirfirewall/engines/topology/routing_nat.py` |
| M49 | Application Connectivity Mapping | `tirfirewall/engines/app_map/engine.py` |
| M50 | Unified Segmentation Matrix | `tirfirewall/engines/segmentation/unified.py` |
| M51 | Network Access Request Management | `tirfirewall/engines/access_request/engine.py` |
| M52 | Policy Change Designer | `tirfirewall/engines/change_designer/engine.py` |
| M53 | Network Change Verification | `tirfirewall/engines/change_verify/engine.py` |
| M54 | Hybrid Network Coverage | `tirfirewall/engines/hybrid/coverage.py` |
| M55 | Continuous Security Assurance | `tirfirewall/engines/assurance/engine.py` |
| M56 | Default Configuration Intelligence & Semantic Validation | `tirfirewall/engines/readiness/defaults.py` |
| M57 | Expanded Vendor Hardening & Benchmark Coverage | `benchmarks/cis/*.yaml` (8 vendor packs + common + WAF + STIG) |
| M58 | Control-Level Pass/Fail Evidence & Coverage Accuracy | `tirfirewall/engines/cis/engine.py`, `ControlResult`, `BenchmarkCoverageMatrix` |
| M59 | Vendor-Specific Remediation Library (Advisory Only) | `tirfirewall/remediation/snippets.py` |

### Consolidated Priority Mapping (`M60–M70` → Existing Modules, Zero Duplication)

| Proposed ID | Priority | Consolidated Capability | Satisfied By Existing Module(s) |
|---|---|---|---|
| M60 | P1 | Unified policy repository & normalized search | `M36`, `M40` |
| M61 | P1 | Rule ownership & business application mapping | `M41`, `M49` |
| M62 | P1 | Automated rule recertification & lifecycle | `M42` |
| M63 | P1 | Configuration collection & change monitoring | `M18`, `M37`, `M38` |
| M64 | P1 | Policy optimization & risk-based cleanup | `M43`, `tirfirewall/engines/hygiene/` |
| M65 | P1 | Dynamic network topology | `M46` |
| M66 | P1 | Multi-hop, routing-aware path analysis | `M29`, `M47`, `M48` |
| M67 | P1 | Unified network segmentation matrix | `M50`, `tirfirewall/engines/segmentation/matrix.py` |
| M68 | P2 | Network access request & approval workflows | `M51` |
| M69 | P2 | Pre-change analysis & post-change verification | `M18`, `M44`, `M52`, `M53` |
| M70 | P2 | Hybrid network, cloud & microsegmentation intelligence | `M21`, `M54` (routers/switches/wireless/SD-WAN/SASE remain honestly `NOT_COVERED_PLANNED`) |

## 3. Data Storage Locations & Threat Model Summary

| Path (under `.tirfirewall/` or `--workspace`) | Contents | Protection |
|----------------------------------------------|----------|------------|
| `vault/` | Raw unredacted client configs (`*.vault.enc`) + `vault.key` | Fernet encrypted **by default**; POSIX `0o700`/`0o600`; **never** placed in `output/` |
| `evidence/` | Redacted evidence excerpts & uploaded artifacts | SHA-256 verified, redacted before save |
| `tirfirewall.db` | Engagements, assets, assessments, findings, manual results, retests, `audit_log`, `audit_checkpoints`, `policy_revisions`, `normalized_rules`, `change_events`, `rule_ownership`, `recertification_records`, `change_requests`, `access_requests`, `assurance_runs` | SQLite WAL, schema v4, parameterized queries, Ed25519 checkpoints |
| `intelligence.db` | Local advisories, lifecycle, conflicts, overrides | Signed offline bundle import (`Ed25519`) |
| `audit_ed25519.pem` / `.pub` | Asymmetric audit checkpoint signing keypair | Private key `0o600`; export checkpoints **off-host** |
| `output/` | Client deliverables ONLY (PDF, Excel, HTML, JSON, CSV) | Internal DB backups refused here by CLI |
