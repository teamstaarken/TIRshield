# TIRinfra — Expert SOW Review, Elimination & Gap Analysis

**Reviewed By:** Principal Security Engineering & Authorized Infrastructure Assessment Team  
**Organization:** Staarken InfoSec  
**Product:** TIRinfra (Enterprise Infrastructure Security Posture & Assessment Platform)  
**Review Date:** 2026-12-27  
**Status:** Approved Baseline Architecture (v1.0)

---

## 1. Executive Verdict

The original SOW establishes a strong, safety-conscious vision for an offline-first, protocol-aware infrastructure security assessment platform covering traditional network infrastructure alongside frequently overlooked enterprise assets (printers, CCTV/NVR, biometric/physical access control, smart office IoT).

However, from a production engineering and real-world penetration testing perspective, the original document has **structural overlaps**, **several unsafe or unreliable requirements**, **missing structural sections** (Parts A §1–§2, Part E numbering, Non-Functional Requirements), and **10 critical industry gaps** — most notably *security of the tool itself*, *machine-enforced Rules of Engagement*, *offline config auditing*, *IPv6/BMC/OT safety*, *evidence chain-of-custody*, and *regulatory compliance mapping*.

This document records exactly what we **eliminated**, **consolidated**, **hardened**, **added**, and **implemented** in TIRinfra v1.0.

---

## 2. Eliminations & Narrowed Scope (Removed Risk, Bloat, or Unreliability)

| Original SOW Item | Issue Identified | Action Taken |
|---|---|---|
| **Automated default-credential testing** (M3, M4, M5, M6, M9) | Even "default credential checks" over HTTP/SSH/RTSP/SNMP trigger account lockouts, tamper alarms, camera/terminal lockups, and cross legal/safety boundaries if run from dictionaries. | **Eliminated** built-in default-password wordlists and automated credential guessing. **Replaced** with passive/metadata default-config indicators (factory banners, setup-wizard pages, default cert subjects), offline config-export checks, and a **single-attempt, lockout-guarded approved credential verification** hook requiring explicit client-supplied test credentials. |
| **Active Wiegand / RS-485 bus probing** (M6) | Cannot be safely or validly performed over IP Ethernet; requires dedicated electrical/hardware taps and physical authorization. | **Removed** from active network engine. Retained as a documented **manual/offline checklist target type** in asset inventory schemas. |
| **Active routing protocol probing (BGP/OSPF)** (M3) | Sending active BGP/OSPF packets risks session resets, route flapping, or outages on core routers. | **Narrowed** strictly to read-only **configuration-export analysis** (auth enabled, passive-interface, prefix-limit, TTL security, plane exposure). |
| **Aggressive active OS stack fingerprinting** (M1) | Crafted raw TCP/IP probes crash fragile embedded stacks (printers, older IP cameras, attendance terminals, OT PLCs) and fail behind NAT/firewalls. | **Narrowed** to passive/banner/TLS/SNMP/HTTP-derived OS fingerprinting with explicit confidence scores and evidence provenance. |
| **"Automatic Device Profile Learning" via blind heuristics** (Part B §4.1) | Autonomous guessing risks binding a destructive or noisy profile to an unknown critical device (e.g., medical or OT equipment). | **Reframed** as deterministic **Evidence-Based Profile Resolution** (weighted multi-signal scoring + confidence threshold) with **analyst-approved profile promotion**; low-confidence devices fall back to passive-only mode. |
| **Unbounded `custom` execution profile** (Part D §7.1) | A raw custom mode could accidentally bypass exclusions, safety blocks, or authorization dates. | **Hardened** so `custom` may tune timeouts/rates/selected checks *within* policy guardrails, but can **never** override exclusions, expired RoE, kill-switch, or OT/life-safety blocklists. |
| **Implicit "live video / print job / door / biometric" references** | Any accidental retrieval of stored print documents, camera streams, or biometric templates creates severe privacy/safety liability. | **Enforced** via hard runtime safety policy blocklist (`never_unlock_doors`, `never_modify_templates`, `never_extract_video`, `never_download_print_docs`) verified in unit tests. |
| **Numbering & Structural Gaps** | Original jumped straight to `## 3.` under Part A (missing §1 Purpose & Non-Goals, §2 Glossary/Architecture), mixed table formatting at §4.7/§5/§6, and omitted Part E heading. | **Restructured** cleanly into documented architecture, operational manual, plugin guide, and troubleshooting documentation. |

---

## 3. Module Consolidation (Eliminating Duplicate Engines)

| Original Overlap | Root Engineering Problem | Consolidated Architecture in TIRinfra |
|---|---|---|
| M1 + M2 + §4.1 + §4.4 + M16 | Five separate specifications touching host discovery, classification, unknown devices, and drift. | Single **Asset Pipeline**: `Ingest/Discover -> Multi-Signal Classifier -> Profile Resolver -> Temporal Asset Store -> Drift/Shadow Diff Engine`. |
| M3–M7 + M8 + §4.2 | Duplicating SNMP/TLS/HTTP/SSH logic inside each device category causes divergence and bugs. | **M8 (`tirinfra.protocols`)** is the *sole* protocol & config-parser adapter layer. **M3–M7 + §4.2** are declarative **Device Profile & Check Plugins** (`tirinfra.plugins`) composed over M8 signals. |
| M15 + M16 + M18 | Splitting assets, history snapshots, and findings across ad-hoc files breaks traceability and retesting. | Unified **SQLite WAL Temporal Schema** (`engagements`, `assets`, `asset_snapshots`, `services`, `findings`, `evidence`, `retest_history`, `exceptions`, `audit_log`, `intel_packages`). |
| M10 + M19 | Mixing intelligence matching with package signing/update transport. | Clean separation: **M19 (`tirinfra.intel.store`)** handles signed offline bundles, verification, rollback, and versions; **M10 (`tirinfra.intel.matcher`)** performs CPE/version/CVE/KEV/EPSS/EOL correlation and 5-tier confidence tagging. |
| M11 + M13 | Conflating network reachability with attack-path modeling. | Strict DAG: **M11 (`tirinfra.analysis.segmentation`)** produces zone reachability matrices & policy violations; **M13 (`tirinfra.analysis.attack_paths`)** consumes M11 edges + M10 findings + M15 criticality to synthesize `theoretical` vs `validated` paths. |

---

## 4. Critical Industry Gaps Added (Missing from Original SOW)

### G1. Self-Security of TIRinfra (Secrets, Redaction, Integrity, Anti-XXE/SSRF)
An assessment platform stores crown-jewel client topologies, credentials, and vulnerability maps. Added:
- **Secret Redaction Engine** (`tirinfra.core.redaction`): Masks SNMP communities, passwords, Authorization/Cookie headers, API tokens, private keys, and sensitive PII before writing logs, evidence, DB rows, or reports.
- **No Plaintext Credential Persistence**: Credentials pass strictly at runtime via environment variables or ephemeral encrypted vault references; never saved in reports, SQLite findings, or CLI history logs.
- **Safe Parsers**: XML parsing hardened via `defusedxml`-equivalent strict entity disabling (blocking XXE/Billion Laughs); CSV formula-injection neutralization (`=`, `+`, `-`, `@` prefixed cleanly on export); strict path-traversal containment inside engagement directories.
- **Tamper-Evident Audit Log**: Hash-chained (`prev_hash` + `SHA-256`) append-only execution log recording actor, engagement, command, target, profile, decision, and timestamp.
- **API Authentication & RBAC**: Scoped API keys (hashed via SHA-256 / constant-time compare) with `viewer`, `analyst`, `lead`, and `admin` roles, CORS disabled by default, loopback binding by default (`127.0.0.1`).

### G2. Machine-Enforced Rules of Engagement (RoE) & Authorization Gate
- Declarative `scope.yaml` schema validating IPv4 **and IPv6** CIDRs, VLANs, client sign-off ticket, valid UTC start/end window, maintenance window flag, rate/concurrency/timeout limits, **exclusion list (strictly overrides allowlist)**, and SHA-256 RoE digest.
- **Default-Deny Gate**: Refuses any active discovery/check if `authorization.approved` is false, date window expired, target is excluded, or target matches safety blocklist.
- **Kill-Switch File / Signal**: Graceful abort saving checkpoint state immediately for safe resumption.

### G3. Offline Configuration Export Auditing Engine (Zero-Packet Deep Assessment)
In enterprise pentests, the deepest, safest findings come from read-only configuration exports rather than active probing. Added structured offline parsers for:
- **Cisco IOS / IOS-XE / NX-OS** (SNMP v1/v2c, Telnet VTY, HTTP server, SSH v1/weak ciphers, BGP/OSPF auth, logging/NTP, service password-encryption, enable secret type).
- **Fortinet FortiOS** (admin ports HTTP/Telnet on WAN/untrusted zones, TLS versions, SNMP, weak admin trusthost).
- **Juniper Junos** (system services telnet/http/ftp, SNMP community, SSH root login, NTP/syslog).
- **Sophos Firewall** (admin portal exposure, weak TLS, SNMP/SSH policies).
- **Printer / Server / SSHD / Generic JSON/YAML Exports** (scan-to-email SMTP encryption, LDAP bind, retention policies, anonymous shares).

### G4. Real-World Pentest Importer Suite
Pentesters rarely start from zero. Added native importers (all offline, safe-parsed):
- **CSV / Excel (XLSX) / JSON** canonical asset inventories.
- **Nmap XML** (`-oX` import — XXE-safe parser extracting host/MAC/ports/banners/OS hints).
- **ARP / MAC / Switch Table & DHCP Lease JSON/CSV** (passive VLAN & topology reconstruction).
- **Observed Flow / Firewall Hit Log CSV/JSON** (real inter-VLAN reachability evidence for M11!).
- **Segmentation Policy YAML** (approved zone matrix defining `allow` / `deny` / `mgmt_only` rules).

### G5. Missing High-Risk Enterprise Asset Classes & Protocols
Extended M2 & M8 device taxonomy and passive safety signatures with:
- **Out-of-Band Management (BMC / IPMI / iDRAC / iLO / Redfish)** — ports 623, 5900, 17988, etc.
- **Virtualization / Hypervisors** (VMware ESXi, Proxmox, vCenter, Hyper-V management).
- **Storage / Backup** (NAS/SAN, NFS, iSCSI, Rsync, SMB signing, backup appliance portals).
- **Identity & Windows Infra Touchpoints** (LDAPS, Kerberos, SMBv1/signing, NetBIOS/LLMNR/mDNS indicators, RDP/WinRM/VNC exposure).
- **VPN Gateways & Remote Access** (SSL-VPN portals, IKE/IPsec, exposed management interfaces).
- **OT / ICS / BMS / Medical Life-Safety Guardrails** (Modbus 502, DNP3 20000, S7comm 102, BACnet 47808, EtherNet/IP 44818, HL7 2575, DICOM 104, IEC 60870-5-104 2404) — automatically tagged **`ot_protected` → strict passive-only**, preventing accidental active probing of safety-critical infrastructure!
- **IPv6 Dual-Stack** support across scope validator, asset store, CIDR matching, and reporting.
- **PKI / TLS & Email/DNS Hygiene** (certificate expiry, weak RSA/EC key size, SHA-1 signatures, hostname/SAN mismatch, deprecated TLS 1.0/1.1, DNS AXFR risk indicators, NTP mode-6 / monlist advisory indicators).

### G6. Evidence Chain-of-Custody & Deterministic Finding IDs
- Stable deterministic fingerprint keys (`engagement + asset + rule_id + port/protocol`) so re-runs and retests automatically correlate findings rather than duplicating rows.
- Every evidence artifact stores `sha256`, `collected_at_utc`, `collector_version`, `rule_version`, `evidence_type`, and `redacted` boolean.

### G7. Regulatory & Compliance Cross-Mapping
Every assessment rule maps cleanly to:
- **CIS Controls v8 / Benchmarks**
- **NIST CSF 2.0 / SP 800-53 Rev 5**
- **ISO/IEC 27001:2022 Annex A**
- **PCI DSS v4.0**
- **MITRE ATT&CK (Enterprise / ICS)**
- **CWE**
- **India CERT-In Directions (2022) & RBI Cyber Security Framework** (key for Staarken InfoSec clients)

### G8. Transparent Risk Scoring Formula & SLA Governance
Documented deterministic risk score (`0.0 – 10.0`) factoring:
- Base technical severity (`CVSS` or rule base)
- Threat intelligence modifier (`CISA KEV` boost, `EPSS` probability modifier)
- Exposure multiplier (`internet`/`guest` > `corp` > `restricted` > `isolated_mgmt`)
- Asset criticality & physical-safety factor (e.g., biometric/firewall/BMC > office printer)
- Verification confidence weight (`confirmed` > `configuration_weakness` > `potential` > `version_indication` > `unverified_match`)
- Mandatory `expires_at` on `Risk Accepted` exceptions + automatic reopening (`Regressed`) when a previously `Closed` finding reappears on retest.

### G9. Resumability, Checkpointing, Telemetry & Skip-Reason Taxonomy
- Every target/check combination records checkpoint status (`pending`, `completed`, `skipped`, `failed`, `aborted`) enabling `--resume`.
- Standardized skip reasons: `excluded_by_scope`, `authorization_missing`, `outside_time_window`, `safety_blocked`, `ot_protected`, `passive_mode`, `auth_required`, `approval_required`, `maintenance_window_required`, `unsupported_profile`, `timeout`, `rate_limited`, `unreachable`, `circuit_breaker_open`.
- Deterministic CLI exit codes (`0` OK, `1` runtime error, `2` scope/validation error, `3` safety/auth block, `4` policy threshold exceeded for CI gates).

### G10. Offline Cryptographic Update Packages, Backup & Multi-Tenant Isolation
- Signed update bundles (manifest JSON + SHA-256 checksums + HMAC-SHA256/Ed25519 signature verification + anti-downgrade version checks + atomic install + snapshot rollback!).
- Per-engagement isolated folders (`output/<ENG-ID>/`) containing snapshots, evidence manifest, logs, backups, and reports.
- `tirinfra database backup` / `verify` / `restore` with SQLite online backup API and SHA-256 verification.
- Zero external CDN dependencies in HTML reports or the Web Dashboard (100% air-gapped operation).

---

## 5. Module Coverage Matrix (Original SOW M1–M20 + Part B–D → Implemented Package)

| SOW Ref | Capability | TIRinfra Module |
|---|---|---|
| M1 | Discovery (Passive-first, CIDR/IPv6, Imports, Optional Safe Active) | `tirinfra/discovery/` |
| M2, §4.1 | Multi-Signal Classification & Evidence-Based Profile Resolution | `tirinfra/classification/` |
| M3–M7, §4.2 | Device-Specific Assessment Profiles & Rules (Cisco, Fortinet, Sophos, Juniper, HP, Canon, Epson, Brother, Ricoh, Xerox, Hikvision, Dahua, ZKTeco, eSSL, IoT, BMC, Hypervisor, Storage, OT Guard) | `tirinfra/plugins/` + `tirinfra/data/profiles/` |
| M8 | Reusable Protocol Engine & Offline Config Export Parsers | `tirinfra/protocols/` + `tirinfra/configs/` |
| M9 | Auth Exposure Metadata & Lockout-Guarded Approved Credential Hook | `tirinfra/protocols/auth_checks.py` + `tirinfra/core/vault.py` |
| M10 | Firmware/CVE/CPE/CVSS/KEV/EPSS/EOL Matcher (5-tier confidence) | `tirinfra/intel/matcher.py` |
| M11 | Segmentation & Inter-VLAN Exposure Matrix + ACL Recommendations | `tirinfra/analysis/segmentation.py` |
| M12 | Security Hardening Baselines (CIS/NIST/ISO/PCI/CERT-In/Custom YAML) | `tirinfra/analysis/baselines.py` + `tirinfra/data/baselines/` |
| M13 | Evidence-Based Risk Scoring & Attack Path Correlation (`theoretical` vs `validated`) | `tirinfra/analysis/risk.py` + `tirinfra/analysis/attack_paths.py` |
| M14 | Safe Validation Engine (Authorization, Rate Limit, Stop Condition, Audit) | `tirinfra/engine/safety.py` + `tirinfra/engine/orchestrator.py` |
| M15 | Unified Asset Inventory & Temporal Intelligence DB (CSV/XLSX/JSON) | `tirinfra/core/db.py` + `tirinfra/importers/` |
| M16 | Continuous Monitoring, Snapshot Diff, Drift & Shadow Detection | `tirinfra/analysis/drift.py` |
| M17 | Reporting & Evidence Management (HTML, PDF, CSV, JSON, XLSX — 17 sections) | `tirinfra/reporting/` |
| M18 | Remediation, Retesting, Exceptions & SLA Workflow | `tirinfra/analysis/remediation.py` |
| M19 | Offline/Online Signed Intelligence Packs, Rollback & Version Tracking | `tirinfra/intel/store.py` |
| M20, §4.3 | Dashboard (Air-gapped SPA + Attack Surface SVG Map), REST API & SIEM/GRC Hooks | `tirinfra/api/` + `tirinfra/integrations/` |
| Part C–E | Scope Validation, RoE Gate, Resumable Workflow, CLI (`tirinfra`), Doctor, Backup | `tirinfra/core/scope.py` + `tirinfra/cli.py` |

---

## 6. Recommended Phased Enterprise Roadmap (Post-v1.0)

1. **Phase 1 (Implemented Now — v1.0 Production Foundation):** Full modular core, safety engine, RoE gate, temporal SQLite DB, asset importers (CSV/XLSX/JSON/Nmap XML/flows), safe discovery/protocol layer, offline config auditors, 18+ device profile plugins, CVE/KEV/EPSS/EOL engine, signed offline update bundles, segmentation matrix, attack paths, compliance mapping, drift detection, remediation/retest workflow, 5-format report engine (PDF/HTML/XLSX/CSV/JSON), air-gapped web dashboard + REST API + RBAC, SIEM/webhook exporters, CLI, demo seed, full test suite, and documentation.
2. **Phase 2 (Field Pilots & Feeds):** Online signed feed mirror sync server (for NVD 2.0 / CISA KEV / FIRST EPSS / vendor CSAP/PSIRT advisories), PostgreSQL backend option for multi-team SOC deployments, SSO/OIDC for the web dashboard, Ed25519 HSM signing pipeline for Staarken InfoSec rule packs.
3. **Phase 3 (Ecosystem Scale):** Native Jira/ServiceNow/DefectDojo bidirectional ticket sync, scheduled worker queues, optional collector agents for segmented remote branch sites, and customer-portal retest self-service.
