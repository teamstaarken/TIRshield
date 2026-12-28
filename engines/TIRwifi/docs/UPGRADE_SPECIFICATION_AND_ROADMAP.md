# TIRwifi v2.0 Upgrade Specification, Gap Assessment & Engineering Roadmap

**Prepared by:** Staarken Security Engineering & Penetration Testing Review Team  
**Baseline Reviewed:** TIRwifi v1.0.0  
**Target Release:** TIRwifi v2.0.0 (Enterprise Release)

---

## 1. Gap Assessment of TIRwifi v1.0

A technical penetration-testing and software-engineering review of `TIRwifi v1.0` identified the following concrete gaps and false-positive risks:

### 1.1 Technical Accuracy & False-Positive Corrections Needed
| Area | v1.0 Behavior (Flaw) | v2.0 Required Correction |
|---|---|---|
| **Rogue AP (`M02`)** | Classified unauthorized OUI broadcasting a corporate SSID directly as `confirmed_rogue`, and documentation used the phrase `"classification guarantee"`. | OUI + SSID mismatch alone proves only `suspicious`. Elevate to `confirmed_rogue` ONLY when corroborated by controller wired-MAC confirmation, switchport/ARP/DHCP/NAC evidence, or authenticated LAN correlation. Remove `"classification guarantee"` everywhere; attach numeric confidence + evidence level (`E1`–`E5`) + reasoning. |
| **WPA3-SAE H2E (`M03`/`M09`)** | Treated missing RSNXE H2E bit automatically as a confirmed vulnerability (`CVE-2019-9494`). | Evaluate H2E applicability and negotiated SAE behavior against the WPA3 profile; report absent H2E on legacy/mixed profiles as `Potentially Affected` / informational hardening unless vulnerable SAE side-channel behavior or transition downgrade is verified. |
| **RADIUS over UDP (`M04`)** | Flagged `RADIUS_UDP_PLAIN` automatically as an unconditional vulnerability. | Assess RADIUS transport in deployment context: network segmentation (isolated management VLAN), shared-secret strength/protection, Message-Authenticator enforcement (CVE-2024-3596), and RadSec availability. UDP inside an isolated OOB management segment is contextual/informational, not automatic High/Critical. |
| **Certificate Validation (`M04`/`M05`)** | Treated absence of explicit certificate pinning (`ServerNames`) identically to missing CA validation. | Separate mandatory CA chain trust, expiry, SAN/hostname validation, and client rejection of untrusted certificates from optional strict pinning. Never mandate pinning universally where enterprise PKI CA validation suffices. |
| **EAP-GTC (`M04`)** | Flagged `EAP-GTC` unconditionally as a weak EAP method alongside `LEAP` and `EAP-MD5`. | Evaluate whether `EAP-GTC` executes *inside* a validated TLS tunnel (`PEAP`/`EAP-TTLS`) versus unencapsulated cleartext exposure. Only unencapsulated or poorly validated tunneled usage is flagged as exposed. |
| **Bluetooth Version (`M07`/`M09`)** | Flagged Bluetooth core `<= 4.0` automatically as vulnerable by version number alone. | Version alone is insufficient. Require correlation with chipset, firmware, pairing mode (`Legacy PIN` vs Secure Connections), or verified CVE applicability (`Unable to Determine` / `Potentially Affected` if firmware unconfirmed). |
| **Deauthentication Frames (`M11`)** | Counted deauth frames above a flat threshold and emitted a vulnerability finding (`M11-DEAUTH-ANOMALY`). | Classify threshold breaches strictly as an `observed_anomaly` event requiring correlation (reason codes, broadcast target, PMF disabled state, sequence gaps, client impact) before escalating. |
| **6 GHz Security (`M01`/`M03`)** | Checked PMF only if `SAE`/`WPA3` matched; lacked dedicated 6 GHz WPA3/OWE/PMF policy rules. | Enforce dedicated 6 GHz compliance rules (mandatory WPA3/SAE or OWE, mandatory PMF Required, no WEP/TKIP/Open fallback). |

### 1.2 Architectural & Capability Gaps
1. **No standardized 5-state hardware capability status** (`SUPPORTED`, `PARTIAL`, `UNSUPPORTED`, `NOT_TESTED`, `REQUIRES_EXTERNAL_HARDWARE`).
2. **No `E1`–`E5` evidence classification, finding confidence scoring, completeness scoring, reviewer false-positive override, or signed evidence manifest / tamper-evident audit chain.**
3. **Database lacks migration runner, integrity verification, backup/restore, retention sanitization, and OS-native secret protection (Windows DPAPI / Linux Secret Service).**
4. **Missing advanced assessment domains:** 802.11r/k/v/be MLO protocol depth (`M16`), honest RF interference telemetry (`M17`), NAC/MAB/Dynamic VLAN (`M18`), L2/L3 wireless network services (`M19`), IoT/CCTV/Printer/MQTT (`M20`), Roaming behaviour (`M21`), multi-vendor config benchmarking (`M22`), contextual BLE/BT security (`M23`), MITRE ATT&CK / KEV / EPSS threat correlation (`M24`), and multi-site sensor monitoring (`M25`).
5. **Missing enterprise delivery controls:** RBAC, CycloneDX SBOM generation, signed app/intel updates, and plugin extensibility.

---

## 2. Existing vs. Proposed Feature Matrix

| Capability Domain | TIRwifi v1.0 | TIRwifi v2.0 |
|---|---|---|
| **Modules** | M01–M15 | M01–M15 (upgraded accuracy & depth) + **M16–M25** (10 new modules) |
| **Hardware Capability Engine** | Basic adapter check | 5-state matrix (`SUPPORTED`, `PARTIAL`, `UNSUPPORTED`, `NOT_TESTED`, `REQUIRES_EXTERNAL_HARDWARE`) + chipset/OS/permissions |
| **Evidence & Audit Integrity** | SHA-256 file hashes + SQLite log | `E1`–`E5` Evidence Levels + **Ed25519 Signed Manifest** + **SHA-256 Hash-Chained Audit Log** |
| **False-Positive / Confidence Control** | ValidationStatus enum | Numeric Confidence (`0–100%`), Completeness Score, Cross-Module Correlation, Reviewer FP Override & Retest |
| **Risk Scoring** | Raw CVSS per finding | Centralized Risk Scoring Engine combining CVSS, KEV, EPSS, E-level, Confidence & Asset Role |
| **Vault Security** | PBKDF2+Fernet + env passphrase | **Windows DPAPI (`CryptProtectData`)** / Linux Secret Service adapter + PBKDF2+Fernet fallback |
| **DB Lifecycle** | Single schema v1 | Versioned migrations (`v1 -> v2`), `PRAGMA integrity_check`, backup/restore, retention & sanitization |
| **Threat Intel** | Offline CVE JSON + NVD sync | Offline + Online **CISA KEV, EPSS, Vendor Advisories, MITRE ATT&CK Wireless, Signed Ed25519 Intel Bundles** |
| **Enterprise Controls** | Single-site CLI | **RBAC**, **Multi-Site Sensor Sync**, **CycloneDX SBOM**, **Plugin Architecture**, **Signed Update Verification** |

---

## 3. Module-Wise Technical Specifications & Implementation Estimates

### 3.1 Existing Module Upgrades (M01–M15)
- **M01 (Discovery):** Add 802.11be EHT/MLO indicator parsing, 6 GHz PSC/RNR fields, Wi-Fi Direct (`DIRECT-`) & wireless bridge detection.
- **M02 (Rogue AP):** Remove OUI+SSID auto-confirmation; introduce multi-source corroboration scoring (controller + wired ARP/DHCP/NAC + RF proximity) and confidence calibration.
- **M03 (WPA2/WPA3):** Add OWE Enhanced Open, SAE profile H2E applicability checks, transition-mode context, and strict 6 GHz rules (WPA3/OWE + PMF Required).
- **M04 (Enterprise 802.1X):** Contextual EAP-GTC (tunneled vs raw), contextual RADIUS/UDP (segmentation & Message-Authenticator), certificate chain/expiry/SAN validation (separate from optional pinning).
- **M05 (Evil Twin):** Synthetic client profile rejection/acceptance evidence with E4 evidence tagging and explicit cert-trust breakdown.
- **M06 (VLAN Isolation):** Expand with IPv6 RA/reachability checks, DHCP isolation, peer-to-peer isolation, and DNS zone checks.
- **M07 (Bluetooth/BLE):** Require chipset/firmware/CVE or pairing/GATT context before flagging; add BLE RPA privacy check.
- **M08 (Infrastructure):** Integrate with M22 vendor benchmark profiles and configuration drift baselines.
- **M09 (Vulnerability):** Enrich with CISA KEV status, EPSS score, vendor advisory URLs, and chipset/firmware precision.
- **M10 (Client Security):** Support Windows XML, Linux NetworkManager/`wpa_supplicant`, macOS `.mobileconfig`, and Android `WifiConfigStore.xml` profile checks.
- **M11 (Monitoring):** Correlate deauth spikes with PMF state and sequence anomalies; add alert suppression/cooldown and sensor health checks.
- **M12 (Mapping):** Add multi-AP relationship tables, RSSI measurement coverage/dead-zone analysis, and multi-site rollups.
- **M13 (Validation):** Add structured test-case preconditions, E1–E5 evidence linking, RBAC enforcement, and retesting workflows.
- **M14 (Reporting):** Add Executive Risk Score, Evidence Completeness, E1–E5 tags, Reviewer Overrides, Threat Timeline, Signed Manifest hash, and SBOM reference.
- **M15 (Governance):** Require written/signed authorization artifact validation (CLI flag alone is insufficient without `client_authorization_ref` or signed auth record), RBAC checks, retention/sanitization, and hash-chained audit logs.

### 3.2 New Modules (M16–M25) & Estimates
| ID | Name | Key Technical Capabilities | Hardware Gating | Est. Effort |
|---|---|---|---|---|
| **M16** | Advanced 802.11 Protocol Security | Beacon/Probe manipulation indicators, 802.11w/r/k/v assessment, SAE profile checks, Wi-Fi 6E/7 MLO & downgrade risks | Passive OS (`PARTIAL`) / Monitor PCAP (`SUPPORTED`) | 3 days |
| **M17** | RF Spectrum & Interference Analysis | Channel utilization, co/adjacent-channel overlap, coverage dead-zones, historical RF comparison; non-Wi-Fi interference gated to spectrum hardware | Wi-Fi NIC (`PARTIAL`) / SDR/Spectrum Sensor (`REQUIRES_EXTERNAL_HARDWARE` when absent) | 3 days |
| **M18** | Wireless NAC & Access Control | 802.1X policy review, MAB exposure, guest onboarding checks, dynamic VLAN & quarantine validation via controller/NAC exports & probes | Config/API + Authenticated Interface | 3 days |
| **M19** | Wireless Network Services Exposure | Rogue DHCP/RA detection, DNS/ARP/gateway checks, mDNS/LLMNR/NetBIOS/SSDP/UPnP exposure, captive portal, Wi-Fi Direct/bridge | Authenticated Interface / Capture | 3 days |
| **M20** | Wireless IoT & Smart Device Security | CCTV/printer/attendance/access-control inventory, MQTT exposure, IoT segmentation, firmware CVEs; Zigbee/Thread gated strictly to dedicated radios | Network/Wi-Fi (`SUPPORTED`), Zigbee/Thread (`REQUIRES_EXTERNAL_HARDWARE`) | 3 days |
| **M21** | Wireless Roaming & Client Behaviour | 802.11r FT transition checks, open auto-join, PNL priority, corp-to-guest transition exposure, cert trust persistence, peer isolation | Profile Inspection + Capture | 2 days |
| **M22** | Infrastructure Config Benchmarking | Hardening benchmarks for Cisco, Aruba, Fortinet, Juniper Mist, UniFi, Ruckus, TP-Link Omada via documented APIs/exports + branch drift | Config Export / Controller API | 4 days |
| **M23** | Advanced Bluetooth & IoT Protocol | BR/EDR & BLE pairing/bonding, LE Secure Connections, contextual Just Works analysis (threat-model aware), GATT permission matrix, RPA privacy | OS BT (`PARTIAL`) / BLE Adapter (`bleak`) or Capture | 3 days |
| **M24** | Wireless Threat Intel & Correlation | Cross-module attack pattern chains, rogue+deauth correlation, CISA KEV, EPSS, MITRE ATT&CK Wireless mapping, threat timeline | Pure Analytical / Local+Synced Intel | 3 days |
| **M25** | Multi-Site Wireless Monitoring | Multi-sensor registration, health telemetry, offline branch sync bundles, centralized rogue alerts, multi-site comparison & dashboard | Multi-Sensor JSON Sync | 3 days |

---

## 4. Architecture & Database Changes (v1 -> v2)
- **Schema Migration Engine (`v1 -> v2`):** Adds new normalized tables while preserving all 12 v1 tables:
  - `sensors` (M25 distributed sensors, health, site, last heartbeat)
  - `audit_logs` upgraded/supplemented with `prev_hash` and `entry_hash` (tamper-evident SHA-256 chain)
  - `signed_manifests` (Ed25519 signature over canonical evidence + finding digest per engagement)
  - `rf_telemetry` (M17 channel utilization, noise floor, interference, coverage snapshots)
  - `network_services` (M19/M20 discovered DHCP/DNS/mDNS/SSDP/MQTT/IoT service inventory)
  - `reviewer_decisions` (false-positive approvals, manual confidence/severity overrides, justification, reviewer identity)
  - `rbac_operators` (operator roles: `admin`, `lead_assessor`, `assessor`, `reviewer`, `auditor`)

---

## 5. Hardware Compatibility Matrix
See [HARDWARE_AND_REGULATORY_MATRIX.md](HARDWARE_AND_REGULATORY_MATRIX.md) (updated in v2.0 with the 5-state capability matrix and explicit SDR/Zigbee/Thread hardware boundaries).

---

## 6. Development Roadmap
1. **Sprint 1:** Core v2.0 Engines — Models (`E1`–`E5`, Confidence, Completeness, Risk Score), RBAC, DB v2 Migrations/Integrity/Backup, DPAPI Vault, Signed Evidence Manifest, Hash-Chained Audit Log.
2. **Sprint 2:** Hardware Capability Engine (5-state), Enhanced PCAP parser (`802.11r/k/v/be/MLO`), Threat Intel Engine (KEV/EPSS/ATT&CK/Signed Updates).
3. **Sprint 3:** Technical Accuracy Refactoring across M01–M15 (eliminating all 8 identified false-positive patterns).
4. **Sprint 4:** Implementation of M16–M25, Multi-Vendor Benchmarks (`M22`), Plugin System, and CycloneDX SBOM Generator.
5. **Sprint 5:** Expanded Automated Testing Laboratory, CLI Wiring, Reporting v2.0, Operational Manual, and Full Regression/QA Gate.

---

## 7. Automated Testing Strategy & Quality Gates
- **Unit Tests:** Every module `M01`–`M25`, risk scorer, confidence engine, RBAC, DPAPI/vault, signed manifest tamper detection, hash-chain verification.
- **Accuracy & Anti-FP/FN Regression Tests:** Verify OUI+SSID mismatch stays `Suspicious`, tunneled EAP-GTC is contextual, isolated UDP RADIUS is contextual, generic BT version alone is not confirmed vulnerable, deauth bursts require correlation, and false-negative fixtures are caught.
- **Negative Hardware Tests:** Verify Windows/unprivileged adapters classify monitor mode, SDR RF spectrum, and Zigbee/Thread accurately as `REQUIRES_EXTERNAL_HARDWARE` / `UNSUPPORTED`.
- **Database Migration & Security Tests:** Verify v1 DB upgrades seamlessly to v2 without data loss, integrity checks pass, retention sanitization scrubs expired data, and tampered audit/manifest logs are rejected.

---

## 8. Acceptance Criteria
- Zero regression across all v1.0 tests + 100% pass across all new v2.0 unit, integration, accuracy, negative-hardware, migration, and security tests.
- Clean `ruff` lint and `mypy` strict type check across all modules.
- Signed evidence manifest verification passes cleanly and detects single-byte tampering.
- Every finding includes confidence score, evidence level (`E1`–`E5`), observation vs validation distinction, and remediation status.

---

## 9. Resource & Dependency Requirements
- **Python:** 3.11+ (`pydantic>=2.10`, `typer>=0.15`, `rich>=13.9`, `PyYAML>=6.0.2`, `Jinja2>=3.1.4`, `cryptography>=44.0` for Ed25519/Fernet/PBKDF2, `httpx>=0.28`, `weasyprint`/`reportlab`, `python-pcapng>=2.1`).
- **OS APIs:** Windows `netsh`, `powershell` PnP, `crypt32.dll` DPAPI (via `ctypes`); Linux `iw`, `nmcli`, `bluetoothctl`, Secret Service (`secretstorage`/`keyring` optional).
- **Optional Specialized Hardware:** `mac80211` monitor adapter (Linux), `bleak` BLE GATT stack, SDR/Wi-Spy spectrum sensor, IEEE 802.15.4 (Zigbee/Thread) dongle.
