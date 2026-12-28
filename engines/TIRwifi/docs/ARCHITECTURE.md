# TIRwifi Technical Architecture

**Authoritative Release Metadata:** App `v2.0.0` • Engine `v2.1.0` • DB Schema `v2` • Report Template `v2.1.0` • Bundle Schema `v2.0.0` (Single source in [`tirwifi/core/version.py`](../tirwifi/core/version.py))

## 1. Executive Architectural Overview
**TIRwifi** is an independently deployable, modular Wireless Security Assessment and Penetration Testing Framework built in Python 3.11+ as part of the **Staarken / TIR Security Assessment Ecosystem**.

```text
+---------------------------------------------------------------------------------+
|                         TIRwifi CLI & Local Web UI                              |
|  doctor | engagement | wifi | bluetooth | network | vulnerability | validate |  |
|  monitor | map | report | intel | dashboard | integrate | operator | plugin     |
+----------------------------------------+----------------------------------------+
                                         |
+----------------------------------------v----------------------------------------+
|                Shared Core Quality, Risk, Safety & Lifecycle Engines            |
|  version.py (Single Auth Version + Build ID) • FindingLifecycleEngine (4 IDs)  |
|  RiskScoringEngine (7 Factors, 3 Evidence Metrics) • AssessmentCoverageEngine   |
|  FindingQualityVerifier • SafetyGuard • SecretRedactor • EvidenceManifestSigner |
+--------+-------------------------------+-------------------------------+--------+
         |                               |                               |
+--------v----------+         +----------v----------+         +----------v--------+
| Assessment        |         | 44 Modules          |         | CVE Intelligence  |
| Orchestrator &    |-------->|   M01 ... M44       |<--------| & Compliance Map  |
| Scheduler         |         |  (Audit + Verified) |         | (Offline+Online)  |
+--------+----------+         +----------+----------+         +----------+--------+
         |                               |                               |
+--------v-------------------------------v-------------------------------v--------+
|            Hardware Capability, Acquisition & Validation Abstraction            |
|  CapabilityDetector (5-State Matrix) • Pure-Python PCAP/Radiotap/802.11 Parser  |
|  Wi-Fi/BT/SDR/Zigbee Collectors • Context-Guarded VLAN Probe • Controller APIs  |
+--------+---------------------------------------------------------------+--------+
         |                                                               |
+--------v----------------------+                         +--------------v--------+
| Engagement-Isolated SQLite DB |                         | Encrypted Vault &       |
| (WAL + Schema v2 + Audit Chain)|                         | Ed25519 Signed Evidence |
+-------------------------------+                         +-----------------------+
```

## 2. Evidentiary Tiers, Quality Metrics & Finding Taxonomy
- **Evidence Levels (`E1`–`E5`):** Separates `E1` (`passive_os_scan` / `passive_packet_capture`), `E2` (`config_inspection`), `E3` (`authenticated_connection`), `E4` (`controlled_simulation`), and `E5` (multi-source corroborated). Passive `E1` telemetry alone never auto-confirms Evil Twin (`M05`) or unknown-firmware KRACK vulnerabilities (`M09`).
- **3 Separate Quality Measurements:**
  1. `completeness_score` (structured asset/evidence/SHA-256 attribution completeness)
  2. `confidence_score` (calibrated source reliability and corroboration)
  3. `validation_strength_score` (proof strength by `E1`–`E5` verification tier)
- **5 Separate Finding Categories:** `Security Vulnerability`, `Security Misconfiguration`, `Operational Weakness`, `Performance / Availability Observation` (`M17` RF overlap/dead-zones), and `Informational Observation` (`UNVERIFIED` KRACK checks, corporate-SSID `M06` context).
- **4 Separate Lifecycle Identifiers:** Canonical `finding_id` (`TIRWIFI-NNN`), `detection_event_id` (`DET-*`), `evidence_ids` (`EV-*`), and `retest_id` (`RET-*`).
- **7 Module Execution States:** `COMPLETED`, `PARTIAL`, `NOT_TESTED`, `NOT_APPLICABLE`, `BLOCKED`, `FAILED`, `UNSUPPORTED`.

## 3. 44-Module Architecture (`tirwifi/modules/`)

- **`M01`–`M15` Core Wireless & Governance:** `M01` Discovery, `M02` Corroborated Rogue AP (`Suspected Unauthorized Wireless Asset` when unlisted on passive scan), `M03` WPA2/WPA3-SAE/OWE/PMF/WPS, `M04` Enterprise 802.1X/EAP, `M05` 5-Tier Evil Twin (`Duplicate SSID` -> `Validated Evil Twin`), `M06` Guest VLAN Isolation (+ AirSnitch & Corp-SSID Guard), `M07` Bluetooth/BLE, `M08` Infrastructure Config, `M09` Strict CVE & `UNVERIFIED` KRACK Verification, `M10` Client Posture, `M11` Monitoring, `M12` Topology & Spatial RF Heatmap, `M13` End-to-End Validation & Manifest Signing, `M14` PDF/HTML/JSON/CSV Reporting, `M15` Engagement Governance.
- **`M16`–`M25` Enterprise & Multi-Site:** `M16` 802.11r/k/v/be & MLO Protocol, `M17` RF Spectrum & Consolidated Channel-Plan Performance/Coexistence Observations, `M18` NAC/MAB, `M19` Network Services & ARP Anomalies, `M20` Wireless IoT & Zigbee, `M21` Roaming Behavior, `M22` Multi-Vendor Hardening Benchmark, `M23` Contextual BLE & GATT, `M24` Threat Correlation (MITRE ATT&CK / KEV), `M25` Multi-Site Sensors & Push Sync.
- **`M26`–`M35` Extended Depth & Quality Assurance:** `M26` Wireless Attack Surface, `M27` RADIUS/RadSec/PKI Infrastructure, `M28` Resilience & HA Failover (controller-backed AP redundancy), `M29` Configuration & Security Drift, `M30` Non-Disclosing Credential/Secret Exposure, `M31` Multi-Zone/VPN Segmentation, `M32` Multi-Attribute Asset Fingerprinting (randomized MAC safe), `M33` Built-in & Custom Compliance Benchmarks (`Configuration / Policy Gap`), `M34` Centralized Assessment Coverage & Completeness Engine (unified discovered/in-scope/eligible/tested/assessed-OK/skipped/blocked/unsupported reconciliation), `M35` Independent Finding Quality Verification Engine.
- **`M36`–`M44` Autonomous Enterprise, Privacy & QA Suite:** `M36` Intelligent Network Auto-Discovery & Configuration, `M37` Automated Access & Credential Management (OS keystore/expiry/audit trail), `M38` Multi-Vendor Wireless Controller Integration (Cisco, Aruba, Fortinet, Juniper Mist, UniFi, Ruckus, Omada, Meraki), `M39` Automated Wireless Client Assessment (Windows/Linux profiles, EAP certs, roaming), `M40` Unified Advanced RADIUS & NAC Assessment, `M41` Wireless Network Segmentation & Reachability Engine (with approved service allowlists), `M42` Full Multi-Attribute Configuration Drift Detection, `M43` Continuous Wireless Monitoring & Alerting, `M44` Automated Evidence & Report Quality Assurance Gate (completeness, anti-E5 overclaim, duplicate check, summary/compliance reconciliation).
- **Privacy & Redaction Layer (`tirwifi/core/privacy.py`):** Executive/default Bluetooth personal name & MAC masking, RBAC-gated Restricted Technical Annexure (`Admin`/`Lead Assessor`/`Reviewer`), secret redaction, and configurable retention controls (`TIRWIFI_RETENTION_DAYS`).
- **Network Auto-Discovery, Secure Profile & Continuity Layer (`tirwifi/engine/autodiscovery.py` & `tirwifi/hardware/network_probe.py`):** Automatic host network/adapter/DNS/DHCP/interface collection, 3-mode access selector (`Mode 1 Passive`, `Mode 2 Authenticated`, `Mode 3 Advanced`), vault-backed reusable `network_profiles` (no plaintext SQLite credentials), 6-stage startup preflight + dynamic module planner, and `NetworkChangeDetector` continuity guard.

## 4. Database & TIR Ecosystem Compatibility
- **Schema v2 SQLite WAL** includes strict `engagement_id` isolation across `engagements`, `wireless_networks`, `access_points`, `wireless_clients`, `bluetooth_devices`, `vulnerabilities`, `assessment_results`, `evidence`, `cve_records`, `alerts`, `remediation` (with `retest_id`), hash-chained `audit_logs`, `sensors`, `signed_manifests`, `rf_telemetry`, `network_services`, `reviewer_decisions`, `rbac_operators`, `config_baselines`, `asset_fingerprints`, and `network_profiles` (non-secret metadata only; credentials isolated in `EncryptedSecretVault`).
- **TIR Ecosystem (`schema_version: "2.0.0"`):** Zero hard dependency on `TIRdb`/`TIRweb`, with optional runtime bridge and full standalone JSON/SARIF interoperability.
