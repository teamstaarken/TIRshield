# TIRfirewall v1.0.0 — SOW Review & Gap Elimination Report

**Reviewed by:** Principal Penetration Tester & Lead Security Systems Architect  
**Scope:** Full technical and offensive-security review of *TIRfirewall v1.0.0 Developer Scope of Work (SOW)*

This document records every defect, ambiguity, pentest blind spot, and security hazard identified in the draft SOW and how TIRfirewall v1.0.0 eliminates each one in implementation.

---

## 1. Specification & Structural Defects Fixed

| # | SOW Defect | Resolution in TIRfirewall v1.0.0 |
|---|------------|----------------------------------|
| S1 | **Module numbering collision**: Section 3.1 defines `M01–M24`, while Section 5 reuses `M01–M11` for different functional groups. | Canonical `M01–M24` module table defined in `tirfirewall/core/constants.py` with explicit functional cross-references. |
| S2 | **Skipped section numbers** (jumps from 16 to 21) and duplicated WatchGuard row. | WatchGuard registered exactly once supporting TZ/Firebox model variants via one adapter. |
| S3 | **Finding status mismatch**: Section 10.2 lists `Open / In Progress / Closed` while Section 11 defines a 9-stage workflow. Missing `FALSE_POSITIVE`, `ACCEPTED_RISK` (with approver & expiry), `DEFERRED`, and `NOT_APPLICABLE`. | Unified `FindingStatus` enum strictly separated from `ControlStatus` (`PASS`/`FAIL`/`PARTIAL`/`NOT_APPLICABLE`/`NOT_ASSESSED`/`MANUAL_REVIEW`). |
| S4 | **Weak adapter interface (Section 4.3)**: Stateful `get_firmware_information(self)`, untyped `source`, no capability declaration, no partial-parse warnings. | Immutable `ConfigSource`, stateless `get_firmware_information(normalized)`, explicit `AdapterCapabilities`, `ParseResult` with completeness score/warnings/errors, and typed `UnsupportedCapabilityResult`. |
| S5 | **F5 BIG-IP AWAF & Arista caveats**: Treating a WAF as an L3/L4 firewall yields meaningless findings. | F5 BIG-IP Advanced WAF uses `assessment_profile="waf"` with a dedicated WAF engine (`tirfirewall/engines/waf/`). Arista carries explicit product-scope validation notes in the capability matrix. |
| S6 | **Finding ID instability across retests**: Sequential IDs (`FW-001`) shift when rules are inserted/removed. | Display IDs (`FW-001`) remain human-friendly while retest/drift matching uses deterministic SHA-256 `fingerprint` computed from canonical asset + check/rule target attributes (independent of line order). |
| S7 | **CIS licensing risk**: Bundling copyrighted CIS PDF prose directly. | Ships original Staarken Infosec CIS-aligned reference control definitions with version/ID crosswalks and a YAML/JSON importer for licensed benchmark packs. |
| S8 | **Unrealistic simultaneous 29-vendor parity**: Trying to implement 29 full adapters at once creates brittle stubs falsely claiming compliance. | Honest 3-tier `VENDOR_CAPABILITY_MATRIX`: 10 deep enterprise parsers + 5 cloud export parsers (production/beta with fixture tests) + 9 registered catalog detectors with secret redaction, manual checklists, and explicit `NOT_ASSESSED` / `UNSUPPORTED` reporting. |

---

## 2. Offensive Security / Pentester Gaps Eliminated

| # | Missing / Weak Check in Draft SOW | Added Capability |
|---|-----------------------------------|------------------|
| P1 | **Rulebase gaps beyond RB-001..RB-020** | Added **RB-021** (missing/permissive default deny & implicit intra-zone allow), **RB-022** (egress C2/lateral movement ports: 445, 5985/5986, 389/636, 3389, 22, 23, 21, 25, 6667), **RB-023** (anti-spoofing / uRPF / bogon ingress), **RB-024** (missing IPS/AV/UTM/SSL inspection on allowed internet policies), **RB-025** (negation pitfalls & overly broad SNAT/DNAT hairpinning), **RB-026** (IPv6 policy parity gaps), **RB-027** (permanently active scheduled/emergency bypass rules), and **RB-028** (missing owner/ticket/justification metadata). |
| P2 | **Naive rule shadowing & object expansion** | Exact IPv4/IPv6 CIDR set-inclusion/overlap + port/protocol interval algebra, cycle-safe nested address/service group expansion (depth=32 & item cap=50k), explicit `dynamic`/`fqdn`/`negated` resolution labels so unknowns never produce false compliance or false shadows. |
| P3 | **Missing NAT-order semantics** | Each adapter declares `nat_policy_order` (`pre_nat_dest`, `post_nat_dest`, `mapped_vs_real`, `unknown`). NAT correlation correlates DNAT/VIP exposure and SNAT source-hiding with security rules. |
| P4 | **Unused rule false positives** | Considers observation window, hit-counter availability, device uptime/reboot caveats, and HA failover hit-counter desync. Never recommends immediate deletion solely from `hit_count == 0`. |
| P5 | **Admin security blind spots** | Added checks for password hash scheme strength (MD5/DES/reversible vs PBKDF2/Argon2/SHA-512), brute-force lockout, per-account trusted-host IP allowlists, SSH cipher/KEX/MAC hardening, HTTPS TLS version, SNMPv1/v2c & SNMPv3 authPriv, API token rotation/scoping, and break-glass alerting. |
| P6 | **VPN cryptographic blind spots** | Added IKEv1 Aggressive Mode + PSK (offline crackable), DH/PFS group grading (1/2/5/22/23/24 weak), SA lifetime limits, DPD, anti-replay, `0.0.0.0/0` proxy-ID overbreadth, SSL-VPN TLS/MFA exposure, and **in-memory pre-redaction PSK/hash metadata extraction** so weak PSKs are flagged without ever storing secrets. |
| P7 | **Logging & CERT-In gaps** | Enforces encrypted syslog (TLS/TCP vs UDP 514), implicit-deny logging checks, session start/end NAT correlation logging, NTP authentication/timezone consistency, CERT-In 180-day retention indicator, and strict separation of `configured` vs `delivery_verified` (`NOT_ASSESSED` until proven). |
| P8 | **Generic firmware version comparison bug** | Implemented vendor-aware branch/train version parsers (FortiOS `7.2.8` vs `7.0.15`, PAN-OS `10.2.9-h1`, Cisco ASA `9.16(4)57`, Check Point `R81.20` Jumbo Take, Junos `21.4R3-S5.4`, RouterOS, pfSense Plus vs CE, F5 TMOS) plus feature-condition checks inside the vulnerability applicability state machine. |
| P9 | **Correlated finding inflation** | `CorrelatedExposure` objects link existing finding IDs into attack narratives (e.g., Internet Mgmt + No MFA + Weak Auth + No Logging) without incrementing `summary.total_findings`. |
| P10 | **Attack-path false certainty** | Attack-path graph marks each path with explicit confidence (`theoretical_policy_path`, `routing_constrained_path`, `verified_reachable_path`) and uses bounded cycle-safe traversal. |

---

## 3. Application Security (Self-Hardening) Controls Built In

Because TIRfirewall processes untrusted device configs and generates executive deliverables:

1. **XXE / XML Bombs**: All XML parsed exclusively with `defusedxml` (`forbid_dtd`, `forbid_entities`, `forbid_external`).
2. **YAML Bombs / Arbitrary Deserialization**: `yaml.safe_load` wrapped with byte-size, nesting-depth, and alias-expansion guards.
3. **Archive Attacks (Zip Slip / Bombs)**: Member path confinement, symlink rejection, max file count, max uncompressed bytes, and compression-ratio guard.
4. **Path Traversal**: Strict `Path.resolve().is_relative_to(base)` checks for engagements, evidence, vault, and reports.
5. **SQL Injection**: 100% parameterized SQLite queries, FK enforcement, WAL mode, allowlisted sort columns.
6. **CSV / Excel Formula Injection**: Neutralizes leading `=`, `+`, `-`, `@`, `\t`, `\r` in text exports and workbook cells.
7. **PDF / HTML Markup Injection (XSS)**: `xml.sax.saxutils.escape` for ReportLab `Paragraph` nodes and Jinja2 `autoescape=True` for HTML/Dashboard templates.
8. **Command Injection**: Zero `shell=True`; zero subprocess execution on configuration inputs.
9. **Secret Leakage**: Redaction runs on ingestion prior to working-copy storage, engine analysis, logging, reporting, and optional AI calls. Original raw configs go exclusively to a restricted vault (`0o700`/`0o600` POSIX; optional Fernet AES-128-CBC+HMAC encryption at rest).
10. **Tamper-Evident Audit Trail**: SHA-256 hash-chained append-only `audit_log` table with `verify_chain()` integrity check.
11. **Live Collection Safety**: Explicit scope authorization token required; HTTP client restricts methods to read-only operations and enforces TLS verification by default; SSH command allowlist blocks all mutation verbs; dashboard binds strictly to `127.0.0.1` by default with CSP headers.
12. **AI Prompt Injection Guard**: Redacted untrusted config excerpts wrapped inside strict boundary delimiters with explicit system instruction prohibiting autonomous compliance or firewall mutations.
