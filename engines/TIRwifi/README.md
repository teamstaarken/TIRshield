# TIRwifi — Enterprise Wireless Security Assessment & Penetration Testing Framework

**Part of the Staarken / TIR Security Assessment Ecosystem**  
**Authoritative Release:** App `v2.0.0` (source-driven in [`tirwifi/core/version.py`](tirwifi/core/version.py) & dynamic PEP 621 [`pyproject.toml`](pyproject.toml)) | **Assessment Engine:** `v2.1.0` | **DB Schema:** `v2` | **Report Template:** `v2.1.0`

TIRwifi is a modular, cross-platform (Windows & Linux), offline-capable enterprise wireless security assessment framework spanning **44 specialized modules & core verification engines (`M01`–`M44`)**:

- **Discovery, Protocol, RF & Fingerprinting (`M01`, `M16`, `M17`, `M21`, `M32`):** 2.4/5/6 GHz, `802.11a/b/g/n/ac/ax/be` (Wi-Fi 7 MLO), `802.11w/r/k/v`, multi-attribute asset identification (`M32` — never treating ephemeral randomized MACs as permanent identity), regulatory-qualified RF spectrum/coexistence observations (`M17` cleanly separated as `Performance / Availability Observation`), and roaming checks (`M21`).
- **Rogue AP, WPA2/WPA3, 802.1X/RADIUS & Evil Twin (`M02`–`M05`, `M27`):**
  - Corroborated Rogue AP scoring (`confirmed_rogue` requires controller/LAN/DHCP/NAC proof).
  - WPA2/WPA3-SAE/OWE & 6 GHz mandates (`M03`), non-disclosing PSK checks.
  - Deep enterprise RADIUS/AAA, NAS client CIDR, non-disclosing shared-secret policy, RadSec/BlastRADIUS (`CVE-2024-3596`), EAP-TLS PKI/CRL/OCSP, dynamic VLAN & lockout audit (`M04`, `M27`).
  - **5-Tier Evil Twin Taxonomy (`M05`):** Strictly distinguishes `Duplicate SSID`, `Security divergence`, `Suspicious impersonation`, `Suspected Evil Twin`, and `Validated Evil Twin` (`E4` simulation or controller/LAN-corroborated `E5` only — pure `E1` passive scans never auto-confirm Evil Twin vulnerabilities).
- **Attack Surface, Multi-Zone Segmentation & AirSnitch (`M06`, `M18`–`M20`, `M26`, `M31`):**
  - Complete wireless attack surface (`M26`: Wi-Fi Direct, unauthorized bridges/mesh, mobile hotspots, captive portal HTTPS, AP/controller management interfaces, IPv4/IPv6).
  - **Guest & Multi-Zone Segmentation (`M06`, `M31`) + AirSnitch (NDSS):** Guest/Corporate, Client-to-Client, Inter-SSID/VLAN, Management, IoT, DNS/DHCP, IPv4/IPv6 & Wireless-to-VPN validation — with automatic **Corporate-SSID Context Guard** preventing non-guest adapter tests from falsely flagging Guest VLAN bypass.
  - NAC/MAB (`M18`), L2/L3 Services (`M19`), IoT/CCTV/Printer/MQTT/Zigbee (`M20`).
- **Bluetooth/BLE, Privacy Controls, Firmware CVEs, Config Drift, Secrets, Resilience & Benchmarks (`M07`–`M09`, `M22`–`M23`, `M28`–`M30`, `M33`):**
  - **Bluetooth Executive Privacy Masking (`core/privacy.py`):** Default executive HTML/JSON/CSV/PDF reports mask personal Bluetooth device names and middle MAC octets; unmasked identifiers are gated behind RBAC-authorized Restricted Technical Annexures (`--include-restricted-annex --operator-role "Lead Assessor"`).
  - **Strict KRACK & CVE Verification (`M09`):** Requires manufacturer, model, firmware & advisory patch matching; unknown firmware/patch levels are recorded cleanly as `UNVERIFIED` (`Informational`, deduplicated per physical AP) rather than false vulnerabilities, alongside CISA KEV/EPSS enrichment.
  - Contextual BR/EDR & BLE GATT analysis (`M07`, `M23`), Configuration Drift Detection against SQLite/YAML baselines (`M29`/`M42`), strictly non-disclosing Credential & Secret Hygiene (`M30`/`M37`), HA/Failover/Backup Resilience (`M28`), and Built-in + Custom Org Compliance Benchmarks (`M33`, `Configuration / Policy Gap`).
- **Core Quality, Risk, Coverage, Controller & Extended Enterprise Governance (`M10`–`M15`, `M24`–`M25`, `M34`–`M44`):**
  - **Network Auto-Discovery & Self-Configuring Preflight Engine (`M36`, `tirwifi preflight`, `tirwifi auto`, `tirwifi profile`):** Automatically identifies connected SSID/BSSID/network type, Wi-Fi/Ethernet/VPN/virtual adapters, IPv4/IPv6/subnets/gateways, DNS servers/suffixes, DHCP servers/leases, nearby APs, controller/API availability, and hardware/BT capabilities.
  - **3-Mode Access Selector (`Mode 1 Passive`, `Mode 2 Authenticated`, `Mode 3 Advanced Validation`):** Automatically picks the highest permissible access mode while strictly requiring formal written authorization for active tests (provisional discovery never auto-populates unverified virtual/host subnets as authorized scope).
  - **Automated Access & Credential Vault Audit (`M37`):** OS-backed DPAPI/keyring/PBKDF2-Fernet vault with credential validity checks, expiry warnings, and redacted JSONL access audit trails (`tirwifi profile vault-health`).
  - **Multi-Vendor Controller & Automated Client Assessment (`M38`, `M39`):** Native integration across 7+ controller vendors (Cisco, Aruba, Fortinet, Juniper Mist, UniFi, Ruckus, Omada, Meraki) for AP/firmware/SSID/VLAN/client/rogue/event telemetry (`tirwifi wifi controller-sync`), plus automated Windows/Linux WLAN profile & EAP cert auditing (`tirwifi wifi client-auto`).
  - **Unified Enterprise Assessment & Evidence QA (`M40`–`M44`):** Unifies RADIUS/NAC (`M40`), segmentation/service allowlists (`M41`), full multi-attribute configuration drift (`M42`), continuous alerting (`M43`), and Automated Evidence & Report Quality Assurance (`M44`, `tirwifi validate qa`) enforcing strict anti-overclaim (`E5` requires independent non-E1 corroboration; overlapping 2.4 GHz channels consolidated cleanly).
  - **Secure Network Profile Manager & Assessment Continuity:** Matches/creates reusable network profiles (`network_profiles`) storing credentials strictly in `EncryptedSecretVault`, intelligently selects runnable `M01`–`M44` modules, and detects mid-run SSID/BSSID/gateway/interface changes (`NetworkChangeDetector`).
  - **Finding Lifecycle & Deduplication Engine (`core/lifecycle.py`):** Stable fingerprinting (`Engagement + Asset + Rule + Affected Component`) and 4 distinct IDs (`Finding ID`, `Detection Event ID`, `Evidence IDs`, `Retest ID`).
  - **Single Authoritative Risk Scoring Engine (`core/risk.py`):** 7-factor model synchronized identically across `M13`, `M35`/`M44`, Executive Summary, and JSON/HTML/PDF reports.
  - **Centralized Coverage & Reconciliation Engine (`M34`/`core/coverage.py`):** Unifies discovered/in-scope/eligible/tested/assessed-OK/skipped/blocked/unsupported counters and exact arithmetic `coverage_pct` across Module Execution and Coverage tables (`COMPLETED`, `PARTIAL`, `NOT_TESTED`, `NOT_APPLICABLE`, `BLOCKED`, `FAILED`, `UNSUPPORTED`).
  - Ed25519 Signed Manifests & Software Updates, SHA-256 hash-chained audit logs, PBKDF2-SHA256 RBAC, Windows DPAPI vault, CycloneDX SBOM, local interactive dashboard, and multi-site `M25` sensor push sync.

## Quick Start

### Windows PowerShell / Linux Bash
```powershell
pip install -e .
tirwifi --version
tirwifi doctor
# Network-aware zero-reconfig workflow (auto-discover, preflight, match profile, assess & report)
tirwifi preflight
tirwifi auto --output-dir .\tirwifi_outputs\reports
# Or explicit engagement & lab workflow
tirwifi engagement create --engagement-id ENG-2026-001 --client "Acme Bank" --auth-ref "SOW-2026-01" --corporate-ssids "Corp-WiFi" --guest-ssids "Guest-WiFi" --confirm-authorized
tirwifi lab run --engagement-id ENG-2026-001
tirwifi manifest verify --engagement-id ENG-2026-001
tirwifi report generate --engagement-id ENG-2026-001 --format all
```

See [END_USER_OPERATIONAL_MANUAL.md](docs/END_USER_OPERATIONAL_MANUAL.md), [ARCHITECTURE.md](docs/ARCHITECTURE.md), and [UPGRADE_SPECIFICATION_AND_ROADMAP.md](docs/UPGRADE_SPECIFICATION_AND_ROADMAP.md).
