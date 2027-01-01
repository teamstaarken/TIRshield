# TIRfirewall v1.0.0

**Multi-Vendor Firewall Security Assessment & Configuration Audit Platform**  
*Staarken Infosec — TIR Security Assessment Ecosystem*

TIRfirewall is a read-only, offline-first, evidence-driven firewall auditing platform built as a modular monolith with isolated vendor adapters, deep rulebase analysis, CIS-aligned compliance evaluation, vendor-aware firmware/CVE correlation, attack-path analysis, configuration drift tracking, automated retesting, and executive/technical reporting.

## Quick Start

```powershell
# Verify CLI, runtime diagnostics, and 29-platform count
# (Both `tirfirewall` after `pip install --no-build-isolation --no-deps -e .` and `python -m tirfirewall.cli.main` work identically.)
tirfirewall version
tirfirewall doctor
tirfirewall guided
tirfirewall vendors

# Pre-assessment readiness & parser coverage check (M25)
tirfirewall readiness "examples\fortigate_enterprise.conf"

# Assess one or multiple firewall configs offline (quoted Windows-safe paths)
tirfirewall assess "examples\fortigate_enterprise.conf" "examples\paloalto_edge.xml" "examples\f5_awaf.json" -e ENG-DEMO --client "Acme Corp" --baseline enterprise_perimeter --format pdf,excel,html,csv,json --out-dir "output"

# Policy simulation (M29 — config-based hypothetical flow, NOT live packet test)
tirfirewall simulate "examples\fortigate_enterprise.conf" --src 1.2.3.4 --dst 192.168.100.10 --port 443 --proto tcp --in-zone WAN --out-zone DMZ

# Compare baseline vs remediated configuration (finding-level retest & semantic drift)
tirfirewall retest <BASELINE_ASM_ID> "examples\fortigate_remediated.conf"
tirfirewall diff "examples\fortigate_enterprise.conf" "examples\fortigate_remediated.conf"

# Verify SHA-256 evidence, signed audit checkpoint & DB integrity
tirfirewall evidence verify
tirfirewall audit checkpoint --export "output\audit_checkpoint.json"
tirfirewall audit verify
tirfirewall db verify

# Optional local read-only web dashboard (supports TIRFIREWALL_DASHBOARD_TOKEN Bearer auth)
tirfirewall dashboard --host 127.0.0.1 --port 8765

# NSPM / Nipper / Batfish-class workflows
tirfirewall hygiene "examples\fortigate_enterprise.conf"
tirfirewall seg-matrix "examples\fortigate_enterprise.conf" "examples\pci_dss_matrix.yaml"
tirfirewall what-if "examples\fortigate_enterprise.conf" "examples\whatif_proposed_rule.json"
tirfirewall import-hits "examples\fortigate_enterprise.conf" "examples\sample_hits.csv" --window-days 90
tirfirewall assess "examples\fortigate_enterprise.conf" -f stig-ckl -o "output"
```

## Explicitly Out-of-Scope / Later Roadmap
- **Router & switch config review**: Planned for a later phase (dedicated non-firewall baseline).
- **Scheduled change monitoring (MSSP)**: Deferred for managed-service deployments.
- **Automated change deployment**: **No** — TIRfirewall remains read-only by design; remediation snippets are advisory only.
- **Live blocked-traffic validation**: Available strictly as an opt-in Python module (`tirfirewall/integrations/live_validator.py`) requiring active authorization window, scope allowlist, and `opt_in_active_probe=True` (`dry_run=True` default).

## Platform Count Reconciliation (Exact)
- **29 total registered platform entries** representing **24 distinct architectures + 5 virtual deployment variants**:
  - **19 Enterprise**: `10` deep `production_ready` parsers + `9` `catalog_manual_only` detectors with redaction & manual checklists.
  - **5 Cloud-native**: `beta_parser` offline JSON/YAML export parsers (AWS, Azure, GCP, Cloudflare, VMware NSX).
  - **5 Virtual variants**: ASAv, FortiGate-VM, VM-Series/CN-Series, CloudGuard, vSRX (reusing the corresponding production adapters).

## Key Capabilities

- **One Platform, 29 Registered Platforms**:
  - **10 deep production parsers**: Fortinet FortiGate / VM, Palo Alto PA / VM / CN (XML & `set` CLI), Cisco ASA / Secure Firewall / ASAv, Check Point Quantum / CloudGuard (JSON & Gaia `clish`), Sophos XG / XGS, Juniper SRX / vSRX, Netgate pfSense Plus, OPNsense, MikroTik RouterOS, and F5 BIG-IP Advanced WAF (dedicated WAF assessment profile!).
  - **5 cloud export parsers (beta)**: AWS Network Firewall, Azure Firewall, Google Cloud NGFW, Cloudflare One/Gateway, VMware NSX Distributed Firewall.
  - **9 catalog adapters (manual-review honest tier)**: SonicWall, Huawei HiSecEngine USG, Hillstone, WatchGuard (deduplicated once), Forcepoint, Barracuda, Ubiquiti UniFi, Arista (scope-validated), Sangfor.
- **Deep Rulebase Engine (`RB-001`–`RB-028`)**: Cycle-safe nested object/service expansion, exact IPv4/IPv6 CIDR & port-range interval algebra, shadowing/redundancy/conflict analysis, NAT ordering semantics, nuanced hit-count usage status, and non-destructive optimization recommendations.
- **Full Security Domains**: Admin access (MFA, RBAC, trusted hosts, pre-redaction password/hash indicators, SSH/TLS/SNMP), VPN (IKEv1 Aggressive Mode, broken ciphers, DH/PFS, PSK indicators without secret leakage, SSL-VPN, split tunneling), Segmentation (Mermaid + SVG topology), Logging & SIEM (strict `configured` vs `delivery_verified`, CERT-In 180-day retention & NTP), HA & Backup, WAF, and Cloud exposure checks.
- **Firmware & Vulnerability Intelligence**: Vendor-specific branch-aware version parsing (FortiOS, PAN-OS, ASA, Check Point Jumbo Take, Junos, etc.), offline SQLite CVE/CVSS/EPSS/KEV store, feature-condition applicability state machine, and optional online refresh.
- **Hardened Self-Security**: `defusedxml` (no XXE), depth/alias-bounded YAML, zip-slip/bomb-protected archives, path confinement, parameterized SQLite WAL, CSV/Excel formula neutralization, ReportLab/HTML escaping, pre-redaction secret metadata + immediate redaction, restricted raw-config vault (optional Fernet encryption), read-only API/SSH guards, and hash-chained audit trail.
- **Deliverables**: 20-section ReportLab PDF, multi-sheet openpyxl Excel tracker, self-contained HTML report with SVG zone diagram, machine-readable JSON, and formula-safe CSV.

## Documentation

- [SOW Review & Gap Analysis](docs/SOW_REVIEW_AND_GAP_ANALYSIS.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Vendor Capability Matrix](docs/VENDOR_CAPABILITY_MATRIX.md)
- [User Manual](docs/USER_MANUAL.md)
- [Developer Manual](docs/DEVELOPER_MANUAL.md)
- [Security Design](docs/SECURITY_DESIGN.md)
