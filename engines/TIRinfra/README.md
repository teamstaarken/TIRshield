# TIRinfra — Infrastructure Security Assessment Platform

**Organization:** Staarken InfoSec  
**Version:** 1.0.0  
**Architecture:** Modular • Extensible • Offline-First • Safe-by-Default • Protocol-Aware

TIRinfra is an enterprise infrastructure security posture and authorized assessment platform covering network devices, firewalls, printers/MFPs, IP cameras & NVRs, biometric/physical access control terminals, smart office IoT, NAS/storage, UPS power controllers, BMC/IPMI out-of-band interfaces, and hypervisors — with automatic **passive-only safety protection** for OT/ICS/BMS and medical devices.

> **Important:** Review [`docs/SOW_REVIEW_AND_GAP_ANALYSIS.md`](docs/SOW_REVIEW_AND_GAP_ANALYSIS.md) for the complete engineering & penetration-testing review of the original SOW (what was consolidated, eliminated for safety/reliability, and added to meet industry standards).

---

## Key Capabilities

- **Machine-Enforced Rules of Engagement (RoE):** IPv4/IPv6 CIDR allowlists, explicit exclusions (always override), UTC validity windows, maintenance-window gates, SHA-256 scope digests, kill-switch file (`STOP`), and per-host circuit breakers.
- **Self-Hardened Tooling:** Secret/PII redaction before persistence, CSV/XLSX formula-injection neutralization, XXE-safe XML parsing (`defusedxml`), path-traversal containment, Fernet-encrypted credential vault (`max_attempts=1` lockout guard), hash-chained tamper-evident audit logs, and RBAC API keys.
- **Passive-First Discovery & Importers:** Fuse CSV, Excel, JSON, Nmap `-oX` XML, ARP/MAC/DHCP tables, and firewall flow logs — plus optional strictly bounded, scope-gated read-only TCP/TLS/HTTP-HEAD discovery.
- **17 Declarative Device Profile Plugins:** Cisco IOS/NX-OS, Fortinet FortiGate, Sophos Firewall, Juniper Junos, HP/Canon/Generic printers, Hikvision/Dahua CCTV & NVR, ZKTeco/eSSL biometric, Smart Office IoT, NAS/Backup, Smart UPS, BMC/IPMI, Hypervisors, and OT Protected.
- **Offline Config Export Auditors:** Zero-packet auditing of Cisco IOS, FortiOS, Junos, and JSON device configs (including BGP/OSPF auth checks, SNMPv1/v2c, logging, NTP, scan-to-email TLS, LDAP cleartext, retention).
- **Signed Offline Intelligence (M10 + M19):** Ed25519-signed bundles with SHA-256 file manifests, anti-downgrade checks, rollback, and strict 5-tier confidence classification (never marks a CVE `confirmed` solely from a version match).
- **Segmentation, Risk & Attack Paths (M11 + M13):** VLAN exposure matrices, policy violations, recommended ACLs, transparent contextual risk formula (`CVSS + KEV + EPSS + Exposure + Criticality + Confidence`), and NetworkX attack paths (`theoretical` vs `validated`).
- **5-Format Air-Gapped Reporting (M17):** Publication-grade HTML, PDF (pure-Python ReportLab), multi-sheet styled XLSX, formula-safe CSV, JSON, plus SHA-256 `evidence_manifest.json`.
- **Remediation, Drift & Integrations (M16, M18, M20):** Status workflow, SLA dates, expiring risk-acceptance exceptions, auto-reopen on regression, SIEM CEF & ticketing bundles, FastAPI REST API, and air-gapped Web Dashboard with interactive SVG Attack Surface Map.

---

## Quick Start

```powershell
# 1. Install editable (no external download needed if deps are present)
pip install --no-build-isolation --no-deps -e .

# 2. Check offline diagnostics
tirinfra doctor

# 3. Seed synthetic RFC 1918 demo engagement & generate sample inputs + all 5 report formats
tirinfra demo seed --write-inputs samples/inputs --reports

# 4. Validate the generated scope file
tirinfra scope validate --file samples/inputs/scope.yaml

# 5. Inspect assets, findings, segmentation, and audit chain integrity
tirinfra assets list --engagement ENG-DEMO-001
tirinfra findings list --engagement ENG-DEMO-001 --severity critical
tirinfra segmentation --engagement ENG-DEMO-001
tirinfra audit verify

# 6. Launch the air-gapped Web Dashboard & REST API (loopback only by default)
tirinfra serve --host 127.0.0.1 --port 8420
```

## Documentation

- [SOW Review & Gap Analysis](docs/SOW_REVIEW_AND_GAP_ANALYSIS.md)
- [Architecture & Threat Model](docs/ARCHITECTURE.md)
- [End-User Operational Manual](docs/USER_MANUAL.md)
- [Plugin & Rule Development Guide](docs/PLUGIN_DEVELOPMENT.md)
- [Troubleshooting & Exit Codes](docs/TROUBLESHOOTING.md)
