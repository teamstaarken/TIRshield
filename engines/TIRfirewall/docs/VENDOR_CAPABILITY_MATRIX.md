# TIRfirewall v1.0.0 — Vendor Capability Matrix & Documented Limitations

WatchGuard is listed **once** (deduplicated from the draft SOW).  
Total registered platform entries: **29** (19 enterprise + 10 cloud/virtual).

| # | Category | Vendor | Platform | Adapter ID | Support Tier | Config Formats | Profile |
|---|----------|--------|----------|------------|--------------|----------------|---------|
| 1 | Enterprise | Fortinet | FortiGate | `fortinet_fortigate` | `production_ready` | CLI (.conf/.cfg) | network_firewall |
| 2 | Enterprise | Palo Alto Networks | PA / VM / CN Series | `paloalto_panos` | `production_ready` | XML, set CLI | network_firewall |
| 3 | Enterprise | Cisco | ASA / Firepower / Secure Firewall | `cisco_asa` | `production_ready` | CLI (.cfg/.txt) | network_firewall |
| 4 | Enterprise | SonicWall | TZ / NSa / NSsp | `sonicwall` | `catalog_manual_only` | CLI/EXP (manual) | network_firewall |
| 5 | Enterprise | Check Point | Quantum / CloudGuard | `checkpoint_quantum` | `production_ready` | JSON, Gaia clish | network_firewall |
| 6 | Enterprise | Sophos | XG / XGS (SFOS) | `sophos_sfos` | `production_ready` | XML | network_firewall |
| 7 | Enterprise | Juniper Networks | SRX | `juniper_srx` | `production_ready` | Junos set CLI | network_firewall |
| 8 | Enterprise | Huawei | HiSecEngine USG | `huawei_usg` | `catalog_manual_only` | CLI (manual) | network_firewall |
| 9 | Enterprise | Hillstone Networks | E / SG Series | `hillstone` | `catalog_manual_only` | CLI (manual) | network_firewall |
| 10 | Enterprise | WatchGuard | Firebox | `watchguard_firebox` | `catalog_manual_only` | XML/CLI (manual) | network_firewall |
| 11 | Enterprise | Forcepoint | NGFW | `forcepoint_ngfw` | `catalog_manual_only` | XML/JSON (manual) | network_firewall |
| 12 | Enterprise | Barracuda | CloudGen Firewall | `barracuda_cloudgen` | `catalog_manual_only` | PAR/CLI (manual) | network_firewall |
| 13 | Enterprise | Netgate | pfSense Plus / CE | `netgate_pfsense` | `production_ready` | XML (config.xml) | network_firewall |
| 14 | Enterprise | OPNsense | OPNsense | `opnsense` | `production_ready` | XML (config.xml) | network_firewall |
| 15 | Enterprise | MikroTik | RouterOS | `mikrotik_routeros` | `production_ready` | RSC CLI | network_firewall |
| 16 | Enterprise | Ubiquiti | UniFi Gateway / UXG | `ubiquiti_unifi` | `catalog_manual_only` | JSON (manual) | network_firewall |
| 17 | Enterprise | Arista | Arista Security Ecosystem* | `arista_security` | `catalog_manual_only` | CLI/JSON (manual) | hybrid |
| 18 | Enterprise | F5 | BIG-IP Advanced WAF | `f5_bigip_awaf` | `production_ready` | JSON, tmsh | waf |
| 19 | Enterprise | Sangfor | NGAF | `sangfor_ngaf` | `catalog_manual_only` | XML/JSON (manual) | network_firewall |
| 20 | Cloud/Virtual | AWS | AWS Network Firewall | `cloud_firewall_json` | `beta_parser` | JSON/YAML export | cloud_firewall |
| 21 | Cloud/Virtual | Microsoft Azure | Azure Firewall | `cloud_firewall_json` | `beta_parser` | ARM JSON/YAML | cloud_firewall |
| 22 | Cloud/Virtual | Google Cloud | Google Cloud NGFW | `cloud_firewall_json` | `beta_parser` | JSON/YAML export | cloud_firewall |
| 23 | Cloud/Virtual | Cloudflare | Cloudflare One / Gateway | `cloud_firewall_json` | `beta_parser` | JSON/YAML export | cloud_firewall |
| 24 | Cloud/Virtual | VMware | NSX Distributed Firewall | `cloud_firewall_json` | `beta_parser` | JSON/YAML export | cloud_firewall |
| 25 | Cloud/Virtual | Cisco | Secure Firewall Virtual (ASAv) | `cisco_asa` | `production_ready` | CLI (.cfg/.txt) | network_firewall |
| 26 | Cloud/Virtual | Fortinet | FortiGate-VM | `fortinet_fortigate` | `production_ready` | CLI (.conf/.cfg) | network_firewall |
| 27 | Cloud/Virtual | Palo Alto Networks | VM-Series / CN-Series | `paloalto_panos` | `production_ready` | XML, set CLI | network_firewall |
| 28 | Cloud/Virtual | Check Point | CloudGuard | `checkpoint_quantum` | `production_ready` | JSON, Gaia clish | network_firewall |
| 29 | Cloud/Virtual | Juniper Networks | vSRX | `juniper_srx` | `production_ready` | Junos set CLI | network_firewall |

### Known Limitations
- **F5 BIG-IP Advanced WAF** uses the dedicated `waf` profile; L3/L4 rulebase checks are intentionally skipped.
- **Arista*** platforms require validating whether the target device is a traditional stateful firewall, EOS ACL/MSS, or CloudEOS before applying controls.
- **`catalog_manual_only` adapters** detect vendor signatures, redact secrets, preserve SHA-256 chain of custody, and emit `NOT ASSESSED` controls with a structured manual review checklist (no false compliance).
- **Live cloud/SSH/API collection**: Optional read-only connectors enforce written authorization and strict scope allowlists; `paramiko` is an optional extra (`pip install tirfirewall[ssh]`).
- **Encrypted vendor backups** (e.g., password-protected FortiGate `.conf`) must be exported/decrypted offline prior to assessment.
