# TIRwifi End-User Operational Manual

**Product:** TIRwifi — Enterprise Wireless Security Assessment & Penetration Testing Framework  
**Authoritative Release:** App `v2.0.0` • Engine `v2.1.0` • DB Schema `v2` • Report Template `v2.1.0`  
**Suite:** Staarken / TIR Security Assessment Ecosystem  
**Audience:** Security Assessors, Penetration Testers, Network Security Auditors, GRC Teams

---

## 1. Overview, Quality Controls & Operating Principles
TIRwifi conducts authorized wireless security assessments across **44 modules and core governance engines (`M01`–`M44`)** spanning Wi-Fi (2.4 / 5 / 6 GHz, Wi-Fi 6E & Wi-Fi 7 MLO), WPA2/WPA3, 802.1X/EAP/RADIUS (`M04`/`M27`/`M40`), Rogue AP corroboration (`M02`), 5-tier Evil Twin classification (`M05`), Guest & Multi-Zone Segmentation (`M06`/`M31`/`M41` + AirSnitch), Attack Surface (`M26`), Resilience (`M28`), Configuration Drift (`M29`/`M42`), Non-Disclosing Secret Hygiene & Vault Health (`M30`/`M37`), Multi-Attribute Asset Fingerprinting (`M32`), Compliance Benchmarking (`M33`), NAC (`M18`/`M40`), Network Services (`M19`), IoT (`M20`), Roaming & Automated Client Assessment (`M21`/`M39`), Infrastructure Benchmarks & Controller Sync (`M22`/`M38`), Bluetooth/BLE with Executive Privacy Masking (`M07`/`M23`), Threat Correlation (`M24`), Multi-Site & Continuous Monitoring (`M25`/`M43`), Intelligent Network Auto-Discovery (`M36`), Explicit Coverage (`M34`), and Automated Evidence & Report QA (`M35`/`M44`).

**Three-Metric Evidence Model & Evidentiary Tiers (`E1`–`E5`):** TIRwifi separates three independent quality dimensions on every finding and executive KPI:
1. **Evidence Completeness:** Richness of attributed asset metadata, timestamps, SHA-256 linked `EvidenceItem` artifacts, reproduction steps, and remediation text.
2. **Finding Confidence:** Calibrated reliability reflecting source attribution and cross-module corroboration.
3. **Validation Strength (`E1`–`E5`):** Proof rigor of how the finding was obtained:
   - `E1` (`passive_os_scan` / `passive_packet_capture` — capped <= 35% validation strength; **never** auto-confirms Evil Twin or unverified KRACK vulnerabilities)
   - `E2` (`config_inspection` — controller/AP exports, live REST APIs, RADIUS/NAC configs, WLAN profiles)
   - `E3` (`authenticated_connection` — bounded active probing within authorized scope/CIDRs)
   - `E4` (`controlled_simulation` — isolated synthetic-client TLS/certificate trust validation)
   - `E5` (independently corroborated across multiple modules/sources)

**Finding Taxonomy (`FindingCategory`) & Lifecycle IDs:** Findings are classified distinctly into `Security Vulnerability`, `Security Misconfiguration`, `Operational Weakness`, `Performance / Availability Observation` (e.g., overlapping 2.4 GHz RF channels, coverage dead-zones), and `Informational Observation` (e.g., `UNVERIFIED` KRACK patch checks when AP firmware is unknown). Every item carries 4 separate lifecycle identifiers: **Finding ID (`TIRWIFI-NNN`)**, **Detection Event ID (`DET-*`)**, **Evidence IDs (`EV-*`)**, and **Retest ID (`RET-*`)**, deduplicated stably by `Engagement + Asset + Vulnerability Rule + Affected Component`.

**Module Execution States (`ModuleExecutionStatus`):** Methodology and Coverage tables report honest execution states — `COMPLETED`, `PARTIAL`, `NOT_TESTED`, `NOT_APPLICABLE`, `BLOCKED`, `FAILED`, or `UNSUPPORTED` — rather than marking modules completed when zero applicable assets exist.

> **Security & Non-Disclosure Boundary:** TIRwifi intentionally omits destructive frame-injection floods, credential-harvesting Evil Twins, and cryptographic EAPOL/PMKID cracking. Plaintext PSKs, RADIUS shared secrets, private keys, and credentials discovered by `M03`/`M10`/`M30` are masked and redacted automatically (`SecretRedactor`) and never written unredacted into DB rows, evidence files, or reports.

---

## 2. Installation & Environment Setup

### Prerequisites
- **Python:** 3.11 or newer
- **OS:** Windows 10/11/Server or Linux (Ubuntu/Debian/RHEL/Kali)
- **Hardware:** Built-in Wi-Fi/BT adapter for OS-level discovery and VLAN testing; external monitor-mode Wi-Fi adapter (Linux `mac80211`) or PCAP capture for raw 802.11 IE/EAPOL/deauth telemetry.

### Install
```bash
pip install -e .
```
Optional BLE GATT active enumeration extra:
```bash
pip install -e ".[ble]"
```

### Environment Variables (Client Engagement Isolation)
- `TIRWIFI_DB_PATH`: Override SQLite database path (default: `~/.tirwifi/tirwifi.db`)
- `TIRWIFI_VAULT_DIR`: Override encrypted vault directory (default: `~/.tirwifi/vault`)
- `TIRWIFI_VAULT_PASSPHRASE`: Optional passphrase protecting encrypted vault secrets

---

## 3. Complete CLI Command Reference & Execution Procedures

### 3.1 Version & Diagnostics
```bash
tirwifi --version
tirwifi doctor
```
- **Inputs:** None.
- **Authorization:** Not required (read-only local capability check).
- **Expected Output:** Diagnostic table displaying Python runtime, SQLite schema/12-table status, Offline CVE bundle count, Wi-Fi adapter bands/monitor/PMF capabilities, Bluetooth status, PDF engine readiness, and TIR Ecosystem bridge status.
- **Troubleshooting:** If `Wi-Fi Adapter` reports `OS-SCAN ONLY`, raw monitor-mode capture is unavailable on that driver; collect `.pcap`/`.pcapng` via a Linux monitor sensor and pass `--capture`.

---

### 3.2 M15 — Engagement Governance & Scope Definition
```bash
tirwifi engagement create \
  --engagement-id ENG-2026-001 \
  --client "Staarken" \
  --project "Wireless VAPT" \
  --assessor "Lead Wireless Assessor" \
  --location "Mumbai" \
  --corporate-ssids "Airtel_savi_3960" \
  --guest-ssids "Guest" \
  --cidrs "192.168.1.0/24" \
  --corp-targets "192.168.1.1" \
  --auth-ref "SOW-SI-2026-W1" \
  --window-start "2026-12-01T00:00:00Z" \
  --window-end "2026-12-31T23:59:59Z" \
  --region IN \
  --confirm-authorized
```
tirwifi engagement create `
  --engagement-id ENG-2026-001 `
  --client "Staarken" `
  --project "Wireless VAPT" `
  --assessor "Lead Wireless Assessor" `
  --location "Mumbai" `
  --corporate-ssids "Airtel_savi_3960" `
  --guest-ssids "Guest" `
  --cidrs "192.168.1.0/24" `
  --corp-targets "192.168.1.1" `
  --auth-ref "SOW-SI-2026-W1" `
  --window-start "2026-12-01T00:00:00Z" `
  --window-end "2026-12-31T23:59:59Z" `
  --region IN `
  --confirm-authorized
  
tirwifi engagement create --engagement-id ENG-2026-001 --client "Staarken" --project "Wireless VAPT" --assessor "Lead Wireless Assessor" --location "Mumbai" --corporate-ssids "Airtel_savi_3960" --guest-ssids "Guest" --cidrs "192.168.1.0/24" --corp-targets "192.168.1.1" --auth-ref "SOW-SI-2026-W1" --window-start "2026-12-01T00:00:00Z" --window-end "2026-12-31T23:59:59Z" --region IN --confirm-authorized

Add approved BSSID baseline entries:
```bash
tirwifi engagement approve-ap --engagement-id ENG-2026-001 --bssid 00:0B:86:11:22:33 --ssid Corp-Enterprise --vendor Aruba --security WPA3-Enterprise --channel 36
```
Other governance commands:
```bash
tirwifi engagement list
tirwifi engagement show --engagement-id ENG-2026-001
tirwifi engagement authorize --engagement-id ENG-2026-001 --auth-ref "SIGNED-AUTH-01"
tirwifi engagement stop --engagement-id ENG-2026-001
tirwifi engagement complete --engagement-id ENG-2026-001
```
- **Outputs:** Persisted in SQLite (`~/.tirwifi/tirwifi.db`) with immutable `audit_logs` and evidence saved under `tirwifi_outputs/<ENGAGEMENT_ID>/evidence/`.

---

### 3.3 M01 — Wi-Fi Discovery & Inventory
```bash
# Live OS scan (Windows netsh / Linux iw)
tirwifi wifi discover --engagement-id ENG-2026-001

# Offline PCAP / PCAPNG / Airodump CSV / JSON analysis
tirwifi wifi discover --engagement-id ENG-2026-001 --capture ./captures/branch.pcap

# View stored inventory
tirwifi wifi inventory --engagement-id ENG-2026-001
```
- **Expected Output:** Rich table listing SSID, BSSID, OUI Vendor, Band/Channel, 802.11 Standard, RSSI, and Security Mode; persists inventory in `wireless_networks` and `access_points` tables.

---

### 3.4 M02 — Rogue Access Point Detection
```bash
tirwifi wifi rogue-ap --engagement-id ENG-2026-001 --controller-file ./exports/aruba_wlc.json --dhcp-nac-bssids 02:AA:BB:CC:DD:EE
```
- **Inputs:** Prior discovery records in engagement DB + approved AP baseline (`engagement approve-ap`) + optional controller JSON/YAML export + optional DHCP/NAC corroborated BSSIDs.
- **Corroboration & Confidence Behavior:** Distinguishes `confirmed_rogue` (requires controller wired-AP/rogue confirmation, switchport LAN proof, or DHCP/NAC corroboration), `suspicious` (unlisted BSSID/OUI mismatch broadcasting corporate SSID, configuration drift, or strong consumer hotspot — includes numeric confidence score and reasoning), and `neighbor_unknown` (external AP with no corporate SSID overlap). An OUI or SSID mismatch alone is never elevated to `confirmed_rogue` without wired/controller corroboration.

---

### 3.5 M03 — WPA2 / WPA3 Security Assessment
```bash
tirwifi wifi security --engagement-id ENG-2026-001
# Optional organization-approved weak-pattern check
tirwifi wifi security --engagement-id ENG-2026-001 --wordlist ./approved_weak_patterns.txt
```
- **Expected Output:** Identifies Open (non-OWE), WEP, WPA1/TKIP, WPA2/WPA3 transition downgrade risks, missing PMF (`802.11w`), WPS exposure, 6 GHz mandatory WPA3/OWE & PMF rules, and contextual WPA3-SAE H2E profile applicability. Plaintext PSKs are never exposed in reports or logs.

---

### 3.6 M04 — WPA-Enterprise / 802.1X / EAP Assessment
```bash
tirwifi wifi enterprise \
  --engagement-id ENG-2026-001 \
  --profile ./exports/Corp-Enterprise.xml \
  --controller-file ./exports/aruba_wlc.json
```
- **Inputs:** Exported Windows WLAN XML profiles (`netsh wlan export profile`), Linux `.nmconnection` / `wpa_supplicant.conf`, PCAP EAPOL observations, and controller RADIUS configs.
- **Expected Output:** Flags weak unencapsulated EAP methods (`LEAP`, `EAP-MD5`, raw outer `EAP-GTC` — while treating tunneled `EAP-GTC` inside validated PEAP/TTLS contextually), missing CA-chain & server SAN validation, contextual RADIUS UDP segmentation/Message-Authenticator checks, and EAP downgrade policies.

---

### 3.7 M05 — Evil Twin & Wireless Impersonation Assessment
```bash
# Passive duplicate-SSID / divergence analysis
tirwifi wifi evil-twin --engagement-id ENG-2026-001 --profile ./exports/Corp-Enterprise.xml

# Controlled synthetic TLS validation inside isolated lab environment ONLY
tirwifi wifi evil-twin --engagement-id ENG-2026-001 \
  --profile ./exports/test_client.xml \
  --sim-host 127.0.0.1 --sim-port 8443 \
  --confirm-active-validation
```
- **Authorization Requirement:** Isolated simulation requires `--confirm-active-validation`, valid testing window, authorized scope, AND a written authorization reference/document (`--auth-ref` or `--auth-doc` recorded on the engagement). Never collects real employee credentials.

---

### 3.8 M06 — Guest-to-Corporate VLAN Isolation Assessment
Connect your assessment laptop to the authorized **Guest Wi-Fi** interface, ensure internal test targets are inside `--cidrs` / `--corp-targets`, then run:
```bash
tirwifi network isolation \
  --engagement-id ENG-2026-001 \
  --targets "10.20.10.10,10.20.20.15,10.20.30.0/28" \
  --gateway 192.168.50.1 \
  --internal-dns "intranet.corp.local" \
  --peer-ip 192.168.50.24 \
  --confirm-active-validation
```
- **Authorization & Safety:** Blocked with exit code `3` unless `--confirm-active-validation` is passed, engagement has written `--auth-ref`/`--auth-doc`, current time is inside the testing window, and all probed IPs belong to engagement scope.
- **Expected Output:** Reports exact reachable internal IPv4/IPv6 server/printer/CCTV/management ports, DNS leakage, gateway exposure, and AP peer-isolation failures.

---

### 3.9 M07 & M23 — Bluetooth & BLE Assessment
```bash
tirwifi bluetooth discover --engagement-id ENG-2026-001
tirwifi bluetooth assess --engagement-id ENG-2026-001 --capture ./captures/bt_devices.json
tirwifi bluetooth advanced --engagement-id ENG-2026-001 --capture ./captures/bt_devices.json
```
- **Accuracy Behavior:** Mere discoverability, BLE advertising, Bluetooth version alone, or `Just Works` on benign non-sensitive audio/beacon devices never generates false-positive vulnerabilities; findings require correlated pairing, chipset/firmware, GATT permissions, or sensitive threat-model context.

---

### 3.10 M08, M09, M10, M11, M12, M13 Commands
```bash
# M08 Infrastructure Configuration Audit
tirwifi wifi infra-audit --engagement-id ENG-2026-001 --controller-file ./exports/aruba_wlc.json

# M09 Vulnerability / CVE Assessment (offline or online synced)
tirwifi vulnerability assess --engagement-id ENG-2026-001 --controller-file ./exports/aruba_wlc.json
tirwifi intel list
tirwifi intel sync-nvd --keyword "aruba wireless"         # Online only
tirwifi intel import-bundle --file ./cve_update.json     # Offline update

# M10 Client Security Assessment (explicit profile files or read-only local host profile collection without keyMaterial)
tirwifi wifi client-audit --engagement-id ENG-2026-001 --profile ./exports/Airport-Free.xml
tirwifi wifi client-audit --engagement-id ENG-2026-001 --collect-local-profiles

# M11 Anomaly Monitoring, Service Templates & Scheduled Sweeps with SIEM/Webhook Alerting
tirwifi monitor run --engagement-id ENG-2026-001 --cycles 3 --interval 30 --deauth-threshold 10 --syslog-host 10.10.10.50 --webhook-url https://siem.corp.local/webhook
tirwifi monitor service-template --target-os linux --engagement-id ENG-2026-001 --interval-minutes 15

# M12 Topology & Spatial RSSI RF Heatmap Mapping
tirwifi map generate --engagement-id ENG-2026-001 --survey-file ./exports/rf_survey.json --output ./tirwifi_outputs/topology_map.json

# M13 Complete End-to-End Gated Validation (M01..M35 + Coverage + Quality QA + Signed Manifest)
tirwifi validate run `
  --engagement-id ENG-2026-001 `
  --capture ./captures/branch.pcap `
  --controller-file ./exports/aruba_wlc.json `
  --baseline-file ./exports/golden_baseline.json `
  --custom-benchmark ./exports/org_benchmark.yaml `
  --vlan-targets "10.20.10.10" `
  --confirm-active-validation `
  --output-dir ./tirwifi_outputs/reports

# M34 Explicit Assessment Coverage & M35 Independent Quality Verification Standalone Commands
tirwifi validate coverage --engagement-id ENG-2026-001
tirwifi validate verify-quality --engagement-id ENG-2026-001
```

---

### 3.11 M14 — Reporting, Dashboard, Historical Diff & TIR Integration
```bash
# Generate PDF, HTML, JSON, or CSV (default output directory: tirwifi_outputs/reports/)
tirwifi report generate --engagement-id ENG-2026-001 --format pdf
tirwifi report generate --engagement-id ENG-2026-001 --format html
tirwifi report generate --engagement-id ENG-2026-001 --format json
tirwifi report generate --engagement-id ENG-2026-001 --format csv
tirwifi report generate --engagement-id ENG-2026-001 --format all --output-dir ./deliverables

# Multi-location central dashboard & historical comparison
tirwifi report dashboard --output ./tirwifi_outputs/dashboard.html
tirwifi report diff --baseline ENG-2026-001 --current ENG-2026-002

# Finding remediation tracking
tirwifi finding list --engagement-id ENG-2026-001
tirwifi finding retest --engagement-id ENG-2026-001 --finding-id TIRWIFI-001 --status Fixed --notes "Verified WPA3"

# Staarken / TIR Ecosystem exchange
tirwifi integrate export --engagement-id ENG-2026-001 --output ./tirwifi_outputs/tirwifi_bundle.json
tirwifi integrate import --engagement-id ENG-2026-001 --source tirtcp --file ./tirtcp_export.json
```

---

### 3.12 M16–M25 Advanced Modules & Enterprise Governance CLI
```bash
# M16 Advanced 802.11 Protocol Security (802.11r/k/v/w/be, MLO, beacon anomalies)
tirwifi wifi protocol --engagement-id ENG-2026-001 --capture ./captures/branch.pcap

# M17 RF Spectrum & Interference Analysis (JSON or rtl_power CSV sweeps; live SDR gated)
tirwifi wifi rf --engagement-id ENG-2026-001 [--spectrum-file ./rf_sweep.csv] [--live-sdr]

# M18 Wireless NAC & MAB Policy Assessment (export, controller, or Cisco ISE/ClearPass REST API)
tirwifi wifi nac --engagement-id ENG-2026-001 --controller-file ./exports/aruba_wlc.json
tirwifi wifi nac --engagement-id ENG-2026-001 --nac-api-url https://ise.corp.local --nac-vendor cisco_ise --api-token <TOKEN>

# M19 Wireless Network Services Exposure (JSON telemetry, PCAP, local host ARP/IPv6 inspection, or scoped captive portal check)
tirwifi network services --engagement-id ENG-2026-001 --services-file ./exports/services.json
tirwifi network services --engagement-id ENG-2026-001 --pcap ./captures/branch.pcap --inspect-local-host

# AirSnitch (NDSS) Multi-Layer Client Isolation Assessment (GTK, Gateway Bouncing, Port Stealing, Cross-BSSID)
tirwifi network airsnitch --engagement-id ENG-2026-001 --controller-file ./exports/aruba_wlc.json
tirwifi network airsnitch --engagement-id ENG-2026-001 --isolation-file ./exports/isolation.json --peer-ip 10.20.1.50 --confirm-active-validation

# M20 Wireless IoT & Smart Device Security (inventory JSON, scoped probes, and ZEP/PCAP Zigbee/Thread)
tirwifi network iot --engagement-id ENG-2026-001 --iot-file ./exports/iot.json [--zigbee-capture ./zigbee_zep.pcap]

# M21 Wireless Roaming & Client Behaviour Assessment
tirwifi wifi roaming --engagement-id ENG-2026-001 --profile ./exports/Corp-Enterprise.xml

# M22 Multi-Vendor Hardening Benchmarking & Drift (JSON/YAML/CLI .cfg or Live REST API for Cisco/Aruba/Fortinet/Mist/UniFi/Ruckus/Omada)
tirwifi wifi benchmark --engagement-id ENG-2026-001 --controller-file ./exports/cisco_wlc.cfg --baseline-file ./exports/golden.json
tirwifi wifi benchmark --engagement-id ENG-2026-001 --controller-api-url https://mist.corp.local --vendor juniper_mist --api-token <TOKEN>

# M23 Contextual BT/BLE & Optional Live Read-Only bleak GATT Inspection
tirwifi bluetooth advanced --engagement-id ENG-2026-001 [--capture ./exports/bt.json | --live --bleak]

# M24 Wireless Threat Correlation & Online Intelligence Feeds
tirwifi intel sync-kev
tirwifi intel sync-epss
tirwifi intel sync-advisories --feed-url https://intel.corp.local/signed_advisories.json --require-signature
tirwifi intel import-bundle --file ./signed_cves.json --require-signature
tirwifi intel correlate --engagement-id ENG-2026-001

# M25 Multi-Site Sensors, Push Sync & Live Central Dashboard Server
tirwifi sensor register --sensor-id SNS-MUM-01 --site-id MUM-HQ --site-name "Mumbai HQ" --api-token <SENSOR_TOKEN>
tirwifi sensor sync --engagement-id ENG-2026-001 --bundle ./branch_sensor_bundle.json
tirwifi sensor push --engagement-id ENG-2026-001 --sensor-id SNS-MUM-01 --server-url http://127.0.0.1:8450 --api-token <SENSOR_TOKEN>
tirwifi dashboard serve --host 127.0.0.1 --port 8450

# RBAC Operators, Reviewer Decisions, Plugins, Signed App Updates, DB Lifecycle & SBOM
tirwifi operator create --username alice --role reviewer --secret <OPERATOR_SECRET>
tirwifi operator list
tirwifi finding review --engagement-id ENG-2026-001 --finding-id TIRWIFI-004 --decision false_positive --operator alice --token <OPERATOR_SECRET> --reason "Verified authorized lab AP"
tirwifi plugin list --plugin-dir ./plugins
tirwifi plugin run --plugin-id custom-check --engagement-id ENG-2026-001 --plugin-dir ./plugins
tirwifi update verify --manifest ./tirwifi-2.0.0.whl.sig.json --artifact ./tirwifi-2.0.0.whl --min-version 2.0.0
tirwifi update check --feed-url https://releases.corp.local/tirwifi_feed.json
tirwifi manifest sign --engagement-id ENG-2026-001 --signer "Lead Assessor"
tirwifi manifest verify --engagement-id ENG-2026-001
tirwifi db integrity
tirwifi db backup --output ./backups/tirwifi_bak.db --operator alice --token <OPERATOR_SECRET>
tirwifi db enforce-retention --operator alice --token <OPERATOR_SECRET>
tirwifi sbom generate --output ./tirwifi_outputs/tirwifi_sbom.cdx.json
```

---

### 3.13 M26–M35 Enterprise Modules & Core Governance Commands
```bash
# M26 Advanced Wireless Attack Surface (Wi-Fi Direct, bridges, hotspots, portals, IPv4/IPv6 mgmt)
tirwifi wifi attack-surface --engagement-id ENG-2026-001 --controller-file ./exports/aruba_wlc.json

# M27 Advanced RADIUS & Authentication Infrastructure Assessment
tirwifi wifi radius --engagement-id ENG-2026-001 --controller-file ./exports/aruba_wlc.json --radius-file ./exports/radius.json

# M28 Wireless Network Resilience & Availability (HA, failover ACLs, backups, optional maintenance-window probe)
tirwifi wifi resilience --engagement-id ENG-2026-001 --controller-file ./exports/aruba_wlc.json

# M29 Wireless Configuration Drift Detection (save golden baseline or compare against baseline file/engagement)
tirwifi wifi drift --engagement-id ENG-2026-001 --controller-file ./exports/aruba_wlc.json --save-baseline
tirwifi wifi drift --engagement-id ENG-2026-001 --controller-file ./exports/aruba_wlc_current.json --baseline-file ./exports/aruba_wlc.json

# M30 Non-Disclosing Wireless Credential & Secret Exposure Audit
tirwifi wifi secrets --engagement-id ENG-2026-001 --config-file ./exports/cisco_wlc.cfg --profile ./exports/Corp-WiFi.xml --controller-file ./exports/aruba_wlc.json

# M31 Advanced Multi-Zone Network Segmentation Validation
tirwifi network segmentation --engagement-id ENG-2026-001 --controller-file ./exports/aruba_wlc.json --segmentation-file ./exports/seg_policy.json

# M32 Multi-Attribute Asset Fingerprinting & Randomized MAC Identification
tirwifi wifi fingerprint --engagement-id ENG-2026-001

# M33 Wireless Security Compliance Benchmark (built-in + custom YAML/JSON org baseline)
tirwifi wifi compliance-benchmark --engagement-id ENG-2026-001 --controller-file ./exports/aruba_wlc.json --custom-benchmark ./exports/org_baseline.yaml

# M34 Explicit Assessment Coverage & M35 Independent Finding QA Verification
tirwifi validate coverage --engagement-id ENG-2026-001
tirwifi validate verify-quality --engagement-id ENG-2026-001
```

---

### 3.14 Network Auto-Discovery, Secure Profiles, Preflight & Autonomous Mode (`M36`–`M44`)
When moving between networks (office, Client A, Client B), eliminate repeated manual configuration using TIRwifi's network-aware startup, privacy masking, controller sync, and automated QA commands:
```powershell
# 1. Inspect current network identity (SSID/BSSID), IPv4/IPv6, gateway, DNS, DHCP & all interfaces
tirwifi profile detect

# 2. Save a reusable network profile & store secrets ONLY in EncryptedSecretVault (DPAPI / PBKDF2-Fernet)
tirwifi profile save --name "Client A" --ssid "Corp-WiFi" --scope-type corporate --engagement-id ENG-2026-001 --vlan-cidrs "10.20.0.0/16" --vlan-targets "10.20.10.10" --controller-vendor aruba --controller-url "https://wlc.clienta.local" --auth-ref "SOW-2026-A" --confirm-authorized
tirwifi profile set-credential --profile-id <PROFILE_ID> --secret-ref controller_api_token --username api --secret <TOKEN>
tirwifi profile list
tirwifi profile vault-health --engagement-id ENG-2026-001 --profile-id <PROFILE_ID>

# 3. Run 6-stage startup preflight check, M36 auto-discovery & M38-M44 extended modules
tirwifi preflight --engagement-id ENG-2026-001
tirwifi wifi auto-discovery-module --engagement-id ENG-2026-001
tirwifi wifi controller-sync --vendor cisco --controller-file ./exports/wlc.txt --engagement-id ENG-2026-001
tirwifi wifi client-auto --engagement-id ENG-2026-001
tirwifi wifi radius-nac --engagement-id ENG-2026-001 --controller-file ./exports/ctrl.json
tirwifi network reachability --engagement-id ENG-2026-001 --target 10.20.10.10 --confirm-active-validation
tirwifi wifi drift-full --engagement-id ENG-2026-001 --baseline-engagement-id ENG-BASE-001
tirwifi monitor alerting --engagement-id ENG-2026-001
tirwifi validate qa --engagement-id ENG-2026-001

# 4. Run full autonomous assessment & privacy-masked or RBAC-gated reports
tirwifi auto --output-dir .\tirwifi_outputs\reports --confirm-active-validation
# Default reports mask personal BT names; authorized roles can request restricted technical annex:
tirwifi report generate --engagement-id ENG-2026-001 --format all --include-restricted-annex --operator-role "Lead Assessor"
```
- **Access Modes & Scope Safety:** `Mode 1 — Passive Discovery` (minimal access), `Mode 2 — Authenticated Assessment` (approved Wi-Fi/controller/vault credentials & read-only inspection), `Mode 3 — Advanced Security Validation` (requires formal written `--auth-ref`, `--confirm-active-validation` & testing window). Provisional auto-discovered engagements NEVER expose unverified local/Hyper-V/WSL host subnets as authorized scope.
- **Bluetooth Executive Privacy Masking & Restricted Annex:** Personal Bluetooth device names and middle MAC octets are masked automatically across executive/default HTML, JSON, CSV, and PDF outputs; unmasked identifiers are gated strictly behind `--include-restricted-annex` paired with `Admin`, `Lead Assessor`, or `Reviewer` RBAC role.
- **Assessment Continuity:** If SSID, BSSID, gateway, or interface states change mid-run (`auto` or `monitor`), TIRwifi pauses affected tests, preserves partial evidence in SQLite, logs a `network_change_continuity` event, and requires scope revalidation.

---

### 3.15 Reproducible Controlled Wireless Lab
```bash
tirwifi lab provision --output-dir ./tirwifi_outputs/lab_fixtures
tirwifi lab run --engagement-id ENG-LAB-001 --output-dir ./tirwifi_outputs/lab_reports
```
Generated outputs are written to `tirwifi_outputs/lab_reports/ENG-LAB-001_report.{pdf,html,json}` and `ENG-LAB-001_inventory.csv`.

---

## 4. Output Directory Structure
By default, outputs are saved under:
- **Database:** `~/.tirwifi/tirwifi.db`
- **Evidence Artifacts:** `tirwifi_outputs/<ENGAGEMENT_ID>/evidence/EV-*.json` (SHA-256 checksummed)
- **Generated Reports:** `tirwifi_outputs/reports/<ENGAGEMENT_ID>_report.{pdf,html,json}` and `<ENGAGEMENT_ID>_inventory.csv`

---

## 5. Troubleshooting Guide

| Symptom | Cause | Resolution |
|---|---|---|
| `Blocked by safety gate: Active or controlled validation tests require explicit '--confirm-active-validation'` | Safety gate prevented unconfirmed active probing (`M05`/`M06`/`M13`/`M28`/`M31`). | Verify written client authorization and pass `--confirm-active-validation`. |
| `M06-VLAN-NON-GUEST-CONTEXT (Unable to Determine)` | Windows/Linux host was associated with a corporate or non-guest SSID during `M06`/`M31` isolation tests. | Connect the assessment adapter to the configured Guest SSID and re-run `validate run` or `network isolation`. |
| `KRACK CVE-2017-13077 [Patch Status: UNVERIFIED]` | AP runs WPA2 without verified manufacturer/model/firmware version inventory. | Supply AP/controller firmware via `--controller-file` or controller REST API so `M09` can verify patch levels accurately. |
| `Target '...' is outside authorized scope` | IP/SSID/BSSID not listed in engagement `--cidrs` / `--ssids` / `--corp-targets`. | Update engagement scope intentionally if target is approved. |
| `Windows native WLAN API does not expose raw 802.11 monitor mode` | Standard laptop Windows Wi-Fi drivers lack monitor mode. | Use an external Linux monitor adapter to capture `.pcap` and pass `--capture`. |
| `WeasyPrint` native GTK library warning | System lacks GTK/Pango DLLs on minimal Windows/Linux. | TIRwifi automatically falls back to pure-Python ReportLab PDF generation. |
| `Bluetooth adapter returns 0 BLE GATT services` | Passive PnP scan does not open active GATT connections. | Install `pip install -e ".[ble]"` or pass offline BLE/BTSnoop JSON via `--capture`. |
