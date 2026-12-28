# TIRwifi Integration Specification (Staarken / TIR Ecosystem)

## 1. Design Principle
**TIRwifi** operates **100% independently** with zero hard import or runtime dependencies on `TIRdb`, `TIRweb`, `TIRtcp`, `TIRapi`, or `TIRcloud`.

When `tirdb` is available in the Python environment, TIRwifi optionally interoperates cleanly with reusable TIR primitives (CVSS scoring parity and secret redaction chaining) while keeping complete standalone fallbacks for air-gapped deployments.

## 2. Ecosystem Data Exchange Matrix

| TIR Tool | Integrated Telemetry / Findings | Direction & CLI Command |
|---|---|---|
| **TIRtcp / TIRnet** | Wireless management plane open ports (CAPWAP, SNMP, Telnet, HTTP/HTTPS), internal corporate hosts reachable from Guest VLAN | `TIRtcp` JSON -> `tirwifi integrate import --source tirtcp` |
| **TIRweb** | Captive portal / wireless controller web admin vulnerabilities (auth bypass, default UI, XSS/CSRF on AP UI) | `TIRweb` JSON -> `tirwifi integrate import --source tirweb` |
| **TIRapi** | Wireless controller REST API authentication/authorization findings | `TIRapi` JSON -> `tirwifi integrate import --source tirapi` |
| **TIRdb** | Backend RADIUS/NAC/controller database weaknesses | `TIRdb` JSON -> `tirwifi integrate import --source tirdb` |
| **TIRcloud** | Cloud-managed Wi-Fi controller posture (Meraki/Aruba Central/cloud RADIUS) | `TIRcloud` JSON -> `tirwifi integrate import --source tircloud` |
| **SARIF v2.1.0** | Third-party / CI static wireless config or firmware scanner results | `SARIF` JSON -> `tirwifi integrate import --source sarif` |
| **TIRwifi** | Canonical Wireless VAPT bundle (APs, SSIDs, Clients, BT/BLE, Findings, Evidence SHA-256) | `tirwifi integrate export --engagement-id ENG-001` |

## 3. Canonical TIRwifi JSON Bundle Schema (`schema_version: "1.0.0"`)
- `schema_version`: `"1.0.0"`
- `tool`: `"TIRwifi"`
- `tool_version`: `"1.0.0"`
- `engagement`: Engagement governance metadata (`engagement_id`, client, scope, window, authorization)
- `wireless_networks`: Logical SSID inventory (`M01`)
- `access_points`: BSSID/radio/encryption/rogue classification inventory (`M01`, `M02`)
- `wireless_clients`: Client inventory (`M10`)
- `bluetooth_devices`: Bluetooth & BLE device inventory (`M07`)
- `findings`: Normalized findings (`TIRWIFI-NNN`) containing all 16 SOW fields plus `cve_ids`, `cwe`, `cvss_score`, `cvss_vector`, `detection_method`, `validation_status`, `retest_status`, `compliance_refs`, and `fingerprint`
- `evidence_metadata`: SHA-256 integrity manifest (`M14`)
