# TIRwifi Implementation Roadmap & Missing Capabilities Analysis

## 1. Scope Review & Implementation Roadmap

| Phase | Scope & Deliverables | Modules | Status in v1.0 |
|---|---|---|---|
| **Phase 1: Core Governance & Storage** | Canonical models, 12-table engagement-isolated SQLite DB, Scope/Window/Stop/Active-Test safety engine, PBKDF2+Fernet vault, Wi-Fi secret redactor, CVSS v3.1/v4.0, compliance mapper | Core + `M15` | Implemented |
| **Phase 2: Hardware & Passive Telemetry** | Windows (`netsh`, PnP) + Linux (`iw`, `nmcli`, `bluetoothctl`) adapters, OS capability detector, pure-Python PCAP/PCAPNG + Radiotap + 802.11 IE/EAPOL parser, IEEE OUI & BT SIG tables | `hardware/` + `M01` | Implemented |
| **Phase 3: Core Enterprise Priorities** | Evidence-based Rogue AP detection (baseline + controller cross-check), WPA2/WPA3-SAE security & PSK policy checks, WPA-Enterprise/802.1X/EAP/cert validation, Guest-to-Corporate VLAN & peer isolation checks | `M02`, `M03`, `M04`, `M06` | Implemented |
| **Phase 4: Client, BT/BLE, Infra & CVE** | Controlled synthetic Evil Twin client-trust check, BT/BLE security assessment (anti-discoverability-FP), infra config & management plane audit, strict vendor+product+firmware CVE engine, client profile audit | `M05`, `M07`, `M08`, `M09`, `M10` | Implemented |
| **Phase 5: Monitoring, Mapping & Validation** | Anomaly & thresholded deauth monitoring, topology/channel/RSSI SVG mapping, gated active validation orchestrator, historical diff & scheduler | `M11`, `M12`, `M13`, `engine/` | Implemented |
| **Phase 6: Reporting, Lab & Verification** | 18-section PDF/HTML/JSON reports, CSV inventories, central dashboard, reproducible lab simulator, unit/integration/security tests, operational manual | `M14`, `lab/`, `tests/`, `docs/` | Implemented |

## 2. Enterprise Wireless Capabilities Added Beyond Baseline SOW
During SOW review against BFSI (banking/NBFC), corporate campus, and secure examination-centre audit requirements, the following critical capabilities were identified as gaps and integrated into TIRwifi v1.0:

1. **6 GHz / Wi-Fi 6E & Wi-Fi 7 (802.11be) Assessment**:
   - Checks mandatory WPA3-SAE & PMF (`802.11w` required) enforcement on 6 GHz radios.
   - Identifies cross-band security inconsistency (e.g., corporate SSID enforcing WPA3 on 6 GHz while allowing WPA2-TKIP or Open fallback on 2.4 GHz).
   - Parses HT/VHT/HE/EHT capability elements and Reduced Neighbor Report (RNR) where available in PCAPs.
2. **AP Peer / Client-to-Client Isolation Validation (`M06`)**:
   - Beyond guest-to-corporate VLAN separation, verifies whether guest clients on the same SSID are isolated from one another (`peer_isolation` test) — essential for public banking lobbies and examination centres.
3. **Dual-Homed / Multi-Homed Endpoint & SoftAP/Wi-Fi Direct Bridging Check (`M10` / `M02`)**:
   - Detects Windows Hosted Network / Wi-Fi Direct profiles or endpoint multi-homing bridging corporate LAN to ad-hoc/SoftAP wireless networks.
4. **Captive Portal & Pre-Auth Isolation Security Checks (`M06` / `M08`)**:
   - Evaluates HTTP-only portal exposure, unisolated DNS/ICMP egress prior to captive authentication, and shared static voucher indicators.
5. **802.11r Fast BSS Transition (FT) & Roaming Security (`M03` / `M04`)**:
   - Evaluates FT-PSK vs FT-SAE vs FT-802.1X AKM suites and flags mixed roaming security anomalies across multi-AP campuses.
6. **PKI & RADIUS Server Certificate Lifecycle Validation (`M04`)**:
   - Evaluates X.509 expiration, SHA-1/weak signature algorithms, missing Server Auth EKU, and self-signed/untrusted CA chains during authorized TLS/EAP validation.
7. **Indian Regulatory Spectrum Validation (`M01` / `hardware/`)**:
   - Checks Country IE (`IN`) and 2.4 GHz (Ch 1–13), 5 GHz (UNII-1/2/2e/3), and 6 GHz (lower 6 GHz license-exempt) regulatory compliance against WPC/DoT spectrum allocations.
8. **Compliance Mapping (`core/compliance.py`)**:
   - Maps technical evidence to **ISO/IEC 27001:2022**, **NIST CSF 2.0**, **CIS Controls v8**, **PCI DSS 4.0.1**, **DPDP Act 2023 (India)**, **CERT-In Guidelines**, and **RBI Cyber Security Framework**.

## 3. Capability Implementation Status Matrix

| Capability | Detection Tier | Windows Support | Linux Support | Notes |
|---|---|---|---|---|
| Wi-Fi Discovery (`M01`) | Passive OS Scan / PCAP | Full (`netsh`) + PCAP | Full (`iw`/`nmcli`) + PCAP | 6 GHz requires 6E/7 hardware or PCAP |
| Rogue AP Detection (`M02`) | Passive + Baseline + Controller | Full | Full | Distinguishes `confirmed_rogue` vs `suspicious` vs `neighbor_unknown` |
| WPA2/WPA3 Posture (`M03`) | Passive OS / PCAP / Policy Audit | Full (OS + PCAP + Policy) | Full (OS + PCAP + Policy) | WPA3-SAE assessed per-protocol; no live password cracking |
| WPA-Enterprise / 802.1X (`M04`) | PCAP + Profile + TLS Probe | Full | Full | Inspects Windows WLAN XML, NM, `wpa_supplicant`, TLS certs |
| Evil Twin Assessment (`M05`) | Passive Divergence + Controlled Lab Sim | Full (Passive + Synthetic TLS) | Full (Passive + Synthetic TLS) | Uses isolated synthetic CA/user; never deceives live users |
| Guest VLAN Isolation (`M06`) | Authenticated Connection Probe | Full | Full | Bounded, rate-limited CIDR/DNS/port/peer isolation tests |
| Bluetooth & BLE (`M07`) | Passive OS / BTSnoop / BLE Scan | PnP + JSON/BTSnoop (+`bleak`) | `bluetoothctl`/`hcitool` (+`bleak`) | Never flags mere discoverability as a vulnerability |
| Infra & Config Security (`M08`) | Config Export + Mgmt Probe + Controller | Full | Full | Supports Aruba, Cisco, UniFi, Meraki, Generic JSON/YAML |
| CVE Assessment (`M09`) | Offline SQLite + Online Sync | Full | Full | Strict `(vendor, product, firmware_version)` applicability check |
| Client Security (`M10`) | PCAP + Endpoint Profile Export | Full | Full | Evaluates MAC randomization, probed PNL, saved WLAN profiles |
| Anomaly Monitoring (`M11`) | Baseline Diff + PCAP Frame Telemetry | Full | Full | Thresholded deauth/disassoc events classified as anomalies |
| Mapping & Visualization (`M12`) | Analytical + SVG/HTML Charts | Full | Full | Generates SSID-BSSID tree, band/channel/RSSI & segmentation maps |
| Penetration Validation (`M13`) | Engagement-Gated Orchestrator | Full | Full | Enforces authorization, window, scope, stop file, audit log |
| Reporting & Dashboard (`M14`) | PDF / HTML / JSON / CSV | Full | Full | WeasyPrint primary PDF with pure-Python ReportLab fallback |
| Engagement Governance (`M15`) | SQLite WAL + Audit Log | Full | Full | Zero cross-engagement data mixing |

---

> [!NOTE]
> **v2.0.0 Status Update:** The baseline table above reflects TIRwifi v1.0 (`M01`–`M15`). For the implemented TIRwifi v2.0.0 architecture, `M16`–`M25` module matrix, 5-state hardware capability statuses, `E1`–`E5` evidence framework, and false-positive technical corrections, see [UPGRADE_SPECIFICATION_AND_ROADMAP.md](UPGRADE_SPECIFICATION_AND_ROADMAP.md).

