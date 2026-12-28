# TIRwifi Security Review & Safety Architecture (v2.0)

## 1. Safety & Anti-Abuse Controls
- **No Offensive Disruption By Default:** Deauthentication flooding, disassociation flooding, beacon flooding, and live production Evil Twin credential harvesting are permanently classified in `SafetyGuard.DEFAULT_PROHIBITED` and raise `ProhibitedTestError`.
- **Formal Authorization Gate:** A CLI confirmation flag alone (`--confirm-authorized`) is NOT accepted for active validation without a written authorization reference (`--auth-ref`) or signed authorization document (`--auth-doc` SHA-256). Active tests additionally require `--confirm-active-validation`, valid testing window, target within `ScopeValidator`, and no active stop flag/file.
- **Role-Based Access Control (RBAC):** Roles (`admin`, `lead_assessor`, `assessor`, `reviewer`, `auditor`) enforce separation of duties for engagement creation/authorization, active validation, reviewer false-positive overrides, and database sanitization.
- **Non-Disclosing PSK Policy Auditing (`M03`):** Candidate/test passphrases are evaluated strictly in memory against policy rules; only truncated SHA-256 fingerprints are recorded.

## 2. Accuracy & False-Positive Controls
1. **Corroborated Rogue AP (`M02`):** OUI and SSID mismatch alone always classifies as `Suspicious` (E1, calibrated confidence) rather than `Confirmed Rogue`. Elevation to `Confirmed Rogue` (E5) requires controller wired-MAC detection, switchport LAN proof, or DHCP/NAC corroboration.
2. **Contextual Protocol Rules (`M03`/`M04`):** Missing SAE H2E on 2.4/5 GHz, isolated UDP RADIUS with Message-Authenticator, tunneled `EAP-GTC` inside validated TLS, and optional cert pinning are assessed contextually rather than producing misleading High findings.
3. **Bluetooth & BLE Context (`M07`/`M23`):** Discoverability, BLE beacons, version numbers alone, and `Just Works` in benign audio/beacon contexts are never misclassified as vulnerabilities.
4. **Management-Frame Anomaly Classification (`M11`):** Deauth/disassoc spikes are classified as `observed_anomaly` (`Suspected`), not confirmed attacks without correlation.
5. **Strict CVE & Hardware Gating (`M09`/`M17`/`M20`):** Firmware CVEs require exact `(vendor, product, firmware_version)`. Unsupported hardware (monitor NIC, non-Wi-Fi SDR, Zigbee/Thread) is explicitly flagged `REQUIRES_EXTERNAL_HARDWARE` / `UNSUPPORTED`.

## 3. Data Integrity, Vault & Tamper-Evident Audit Controls
- **Ed25519 Signed Evidence Manifests (`manifest sign/verify`):** Cryptographically signs all evidence SHA-256 checksums and finding digests.
- **Tamper-Evident Audit Log Hash Chain (`db integrity`):** Every row in `audit_logs` links via `SHA-256(prev_hash | payload)` so post-hoc modification breaks chain verification.
- **OS-Protected Secret Vault:** Windows DPAPI (`CryptProtectData`) and Linux Secret Service protect the vault master material alongside PBKDF2-SHA256 + Fernet, `SecretRedactor`, and retention sanitization.
