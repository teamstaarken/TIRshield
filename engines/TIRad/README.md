# TIRad v1.0.0 — Standalone Internal Network & Active Directory Security Assessment Platform

**TIRad v1.0.0** is a standalone, zero-dependency (Python 3.10+ stdlib), strictly read-only **assumed-breach Internal Network and Active Directory Security Assessment** platform with zero runtime dependency on external repos or third-party scanners.

## Central Differentiators
1. **Graph-Based Attack Path Correlation Engine (`TIRAD-M19`):** Unified cross-plane graph across AD ACLs (incl. DCSync ACLs, Shadow Credentials, RBCD, gMSA read delegation metadata, `scriptPath`/`homeDirectory`, delegation/PKI flags), nested groups, ADCS ESC1–ESC16, Kerberos, GPO/SYSVOL XML, Trusts, Entra Hybrid, passive NTLM relay surfaces, and network segmentation — featuring non-starving shortest-path search, weighted chokepoint leverage, feasibility classification, blast radius, what-if remediation simulation, and offline XSS-safe SVG diagrams.
2. **Evidence-Based Validation & Freshness:** Distinguishes **`validated`** (≥ 2 independent, asset-matched, non-conflicting, non-stale read-only sources), **`observed`** (single authoritative direct read-only source), and **`inferred`** (correlated/indirect/conflicted/stale) findings and paths with category-specific TTL freshness policies and weakest-link propagation.
3. **Business-Aware 7-Factor Risk Prioritization:** Deterministic `0.0–10.0` scoring driven by CVSS base, business-zone weight (`tier0`, `cloud_tier0`, `payment_zone`, `crown_jewel`, `finance`, `erp`, `database`, `backup`, `virtualization`, `management_plane`, `server_zone`, `dmz`, `corp_user`), asset criticality, network exposure, attack-path hop distance, chokepoint leverage, evidence state, and bounded compensating controls (max 35% reduction).
4. **Consulting-Grade Reporting:** Offline print-ready HTML (and optional WeasyPrint PDF) featuring Cover Page & Document Control, Scope/Guardrail Attestation, clickable TOC, Executive Summary with inline SVG Severity chart & separate **Assessment Coverage Score / Blind-Spot Table**, Auth Baseline Dashboard, Privilege Drift, Attack Path Narratives, What-If Remediation Simulator, 4-Horizon Roadmap, Segmentation Matrix, CIS/MS/ISO 27001:2022/CERT-In/DPDP Benchmark Matrix, Findings Index, 13-field Technical Cards (with CWE, CVSS, Likelihood, Effort, Owner Team, References), Manual Verification Checklist, Asset Inventory, Methodology/Glossary, and SHA-256 Evidence Manifest.

## Mandatory Safety & Security Guardrails (`GR-001`–`GR-007`)
Enforced in [tirad/core/guardrails.py](tirad/core/guardrails.py) via AST audit on every run:
- `GR-001`: No credential extraction, password dumping, or hash harvesting
- `GR-002`: No offline or online password cracking
- `GR-003`: No live NTLM relay execution
- `GR-004`: No authentication coercion triggers (PetitPotam/PrinterBug/etc.)
- `GR-005`: No DCSync execution or domain credential retrieval (ACLs assessed read-only only)
- `GR-006`: No uncontrolled LLMNR / NBT-NS / IPv6 poisoning
- `GR-007`: No automatic Domain Admin compromise, destructive actions, or persistence

All active probes pass through the centralized, fail-closed **Scope Validation Engine** ([tirad/core/scope.py](tirad/core/scope.py)) enforcing **deny-overrides-allow**, IPv4-mapped IPv6 normalization, and DNS re-validation.

## Package Layout
```text
tirad/
├── __init__.py, __main__.py, cli.py, engine.py
├── core/         # schema, catalog, scope, guardrails, vault, database (WAL v2),
│                 # evidence, freshness, validation, risk, compliance,
│                 # benchmarks, coverage, baseline, plugins, doctor, telemetry
├── importers/    # nmap (XXE-safe), masscan, bloodhound (v4/v5, Zip-Slip safe)
├── modules/
│   ├── ad/       # runner, ldap, kerberos, acl, posture, adcs, gpo, laps,
│   │             # trusts, drift, lifecycle, hybrid, auth_baseline, collector
│   └── network/  # runner, discovery, smb, tls, ntlm, services, protocols,
│                 # dns, snmp, ipv6, segmentation, assets, endpoints
├── graph/        # attack_paths, feasibility, correlation, simulator
├── integrations/ # siem (Splunk HEC, Sentinel, Elastic ECS, Syslog RFC 5424, webhook)
└── reporting/    # exporter (HTML/JSON/CSV/SARIF/CEF + HMAC seal), narrative, pdf (optional)
scripts/          # collect_ad_offline.ps1 (read-only .NET ADSI, zero RSAT, zero secret reads)
examples/         # sample_lab_snapshot.json, hardened_domain_snapshot.json
tests/            # test_core, test_importers, test_ad_modules, test_network_modules,
                  # test_attack_paths, test_reporting_cli
docs/             # USER_MANUAL.md, DEVELOPER_MANUAL.md, ARCHITECTURE.md, ACCEPTANCE_MATRIX.md
```

## Quick Start & CLI Reference
```powershell
# Optional editable install (zero mandatory pip dependencies)
python -m pip install --no-deps -e .

# Diagnostics, guardrails, and plugin discovery
python -m tirad --version
python -m tirad --doctor
python -m tirad --check-guardrails --evidence-out .\artifacts\guardrails.json
python -m tirad --list-plugins

# Validate scope without sending network packets
python -m tirad --scope-file .\scope.txt --check-targets 10.10.1.10 10.10.99.5 --resolve-dns

# Full offline assessment with SIEM bundle, ZIP evidence, optional PDF & HMAC seal
$env:TIRAD_SEAL_KEY = "<strong-random-key>"
python -m tirad `
  --snapshot .\examples\sample_lab_snapshot.json `
  --allow 10.10.0.0/16 --deny 10.10.99.0/24 `
  --engagement-id ENG-LAB-001 `
  --output .\artifacts\lab_run `
  --compensating-control edr_monitored `
  --export-evidence-zip --export-siem `
  --format all,pdf --no-live-probes `
  --seal --seal-key-env TIRAD_SEAL_KEY

# Verify cryptographic workspace seal
python -m tirad --verify-seal .\artifacts\lab_run --seal-key-env TIRAD_SEAL_KEY --require-hmac

# Collect read-only AD snapshot on a domain-joined Windows host (no RSAT required)
powershell -ExecutionPolicy Bypass -File .\scripts\collect_ad_offline.ps1 -OutputPath .\ad_snapshot.json

# Run full domain-organized test suite
python -m pytest -v
```

See [docs/USER_MANUAL.md](docs/USER_MANUAL.md), [docs/DEVELOPER_MANUAL.md](docs/DEVELOPER_MANUAL.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), and [docs/ACCEPTANCE_MATRIX.md](docs/ACCEPTANCE_MATRIX.md) for complete documentation.
