# Changelog

All notable changes to TIRfirewall will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2027-01-01

### Added
- **Architecture & Core (M01–M03, M24)**: Modular monolith aligned with the Staarken Infosec TIR ecosystem, canonical M01–M24 module registry, strict Pydantic v2 normalized firewall data model, deterministic finding fingerprints, SQLite WAL persistence layer with parameterized queries, and tamper-evident SHA-256 hash-chained audit logging.
- **Security Controls**: `defusedxml` XML parsing, depth/alias-safe YAML parsing, zip-slip/bomb-protected archive handling, path traversal confinement, pre-redaction secret metadata extraction + multi-vendor secret redaction, restricted raw-config vault (with optional Fernet encryption at rest), read-only API/SSH allowlists, scope authorization guard, CSV/Excel formula-injection neutralization, ReportLab XML escaping, Jinja2 autoescaping, and AI prompt-injection delimiters.
- **Multi-Vendor Adapters (M04–M05, M21)**:
  - Production parsers & detectors: Fortinet FortiGate / FortiGate-VM, Palo Alto PA / VM / CN (XML & `set` CLI), Cisco ASA / Secure Firewall, Check Point Quantum / CloudGuard (JSON & Gaia `clish`), Sophos XG / XGS (XML), Juniper SRX / vSRX (`set`/hierarchical), Netgate pfSense Plus (XML), OPNsense (XML), MikroTik RouterOS (`.rsc`), F5 BIG-IP Advanced WAF (dedicated WAF assessment profile).
  - Cloud firewall offline export parsers: AWS Network Firewall, Azure Firewall, Google Cloud NGFW, Cloudflare One/Gateway, VMware NSX Distributed Firewall.
  - Honest registered catalog adapters with signature detection, redaction, and manual checklists for SonicWall, Huawei HiSecEngine USG, Hillstone E/SG, WatchGuard Firebox (deduplicated once), Forcepoint NGFW, Barracuda CloudGen, Ubiquiti UniFi UXG, Arista Security Ecosystem, and Sangfor NGAF.
- **Assessment Engines (M06–M15, M21–M22)**:
  - Deep Rulebase Engine (`RB-001` through `RB-028`) with cycle-safe nested address/service group expansion, exact IPv4/IPv6 CIDR & port-range interval algebra, shadowing/redundancy/conflict detection, NAT-aware correlation, usage/hit-count nuance, and policy optimization planner.
  - Administrative Security, VPN Security (IKEv1/v2, Aggressive Mode, DH/PFS, ciphers, PSK metadata without exposing secrets, SSL-VPN, split tunneling, certificates), Network Segmentation (with Mermaid & SVG topology generation), Logging & SIEM (explicitly separating configuration vs delivery verification, CERT-In 180-day retention & NTP checks), HA & Backup, dedicated WAF engine, and Cloud exposure engine.
  - CIS-aligned Benchmark Engine with `PASS`/`FAIL`/`PARTIAL`/`NOT_APPLICABLE`/`NOT_ASSESSED`/`MANUAL_REVIEW` semantics and framework crosswalks (CERT-In, ISO/IEC 27001:2022, NIST CSF 2.0, NIST SP 800-41, PCI DSS v4.0.1).
  - Vendor-specific Firmware & Lifecycle Intelligence (branch-aware parsers for FortiOS, PAN-OS, ASA, Check Point Jumbo Take, Junos, RouterOS, pfSense/OPNsense, TMOS) and offline CVE/CVSS/EPSS/KEV Vulnerability Intelligence Store with applicability state machine and conflict/override tracking.
  - Risk & Correlation Engine keeping CVSS strictly separate from internal 0–100 configuration risk scoring and reporting correlated attack-exposure chains without inflating finding counts.
  - Attack-Path Analysis Engine (zone/NAT/policy graph with confidence tiers) and Configuration Drift Engine.
  - Cross-Firewall Policy Consistency & Organization Posture Engine.
  - Manual Assessment Engine with evidence-backed analyst results.
- **Evidence, Remediation, Retest & Reporting (M16–M20, M23)**:
  - Evidence vault with SHA-256 chain-of-custody verification.
  - Full finding lifecycle tracker with owner, due date, comments, false-positive and accepted-risk-with-expiry workflows.
  - Automated before/after retest engine matching deterministic finding fingerprints.
  - 20-section ReportLab PDF report, multi-sheet openpyxl Excel tracker, machine-readable JSON, formula-safe CSV, and self-contained HTML report with Staarken Infosec branding.
  - Read-only connector abstractions (REST/SSH/NETCONF/Cloud) and optional redacted pluggable AI assistant interface.
  - Full Typer CLI (`tirfirewall`) and optional read-only FastAPI local dashboard (`127.0.0.1` default).
