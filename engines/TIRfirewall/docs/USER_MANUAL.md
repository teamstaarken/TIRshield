# TIRfirewall v1.0.0 — User Operational Manual

**Minimum Python:** `3.11+` (tested across 3.11–3.14 in CI; Python 3.10 is EOL).

## 1. Installation, Offline Install & Upgrade

### Standard editable install
```powershell
# Windows (PowerShell)
python -m pip install -e ".[dashboard]"
tirfirewall doctor
```
```bash
# Linux / macOS
python3 -m pip install -e ".[dashboard]"
tirfirewall doctor
```

### Offline / air-gapped install
1. On a connected staging machine matching target OS/Python:
   ```bash
   python -m pip download -d wheelhouse . ".[dashboard]"
   ```
2. Transfer `wheelhouse/` and the repository to the isolated host, then install:
   ```bash
   python -m pip install --no-index --find-links wheelhouse -e .
   ```

### Upgrade
```bash
python -m pip install --no-build-isolation --no-deps -e .
tirfirewall db verify   # Runs idempotent v1 -> v2 schema migrations and checks integrity
```

> **Note on `docx` extra:** `pyproject.toml` reserves `tirfirewall[docx]` (`python-docx`) as an optional extra, but DOCX report generation is **not** exposed as a CLI export format in v1.0.0 (supported formats: `pdf`, `excel`/`xlsx`, `html`, `csv`, `json`).  
> **Note on live collection:** Live API/SSH connectors exist only as Python library classes (`tirfirewall/integrations/connectors.py`), **not** as CLI commands in v1.0.0. Use offline config upload for CLI assessments.

## 2. Vendor Capability Summary (Exact Count: 29 Entries)

| Tier | Count | Platforms |
|------|-------|-----------|
| **`production_ready`** | **10** (+ 5 virtual variants = 15 entries) | Fortinet FortiGate / FortiGate-VM, Palo Alto PA / VM / CN (XML & `set`), Cisco ASA / FTD / ASAv, Check Point Quantum / CloudGuard (JSON & Gaia `clish`), Sophos XG / XGS (XML), Juniper SRX / vSRX (`set`), Netgate pfSense Plus / CE (XML), OPNsense (XML), MikroTik RouterOS (`.rsc`), F5 BIG-IP Advanced WAF (JSON & `tmsh`, `waf` profile) |
| **`beta_parser`** | **5** | AWS Network Firewall, Azure Firewall, Google Cloud NGFW, Cloudflare One/Gateway, VMware NSX Distributed Firewall (offline JSON/YAML exports) |
| **`catalog_manual_only`** | **9** | SonicWall, Huawei HiSecEngine USG, Hillstone, WatchGuard Firebox (deduplicated once), Forcepoint, Barracuda, Ubiquiti UniFi UXG, Arista Security Ecosystem (scope-validated), Sangfor NGAF (detect + redact + `NOT ASSESSED` + manual checklist) |

Full per-platform format table: [VENDOR_CAPABILITY_MATRIX.md](VENDOR_CAPABILITY_MATRIX.md). Do not market `catalog_manual_only` entries as automated parsers.

## 3. Canonical 10-Step Engagement Workflow

Both `tirfirewall` and `python -m tirfirewall.cli.main` are equivalent entry points. `-f`/`--format` and `-o`/`--out-dir` are identical aliases.

1. **Check runtime & dependencies**:
   ```powershell
   tirfirewall doctor
   ```
2. **Create engagement** (with explicit approval window and separated scopes):
   ```powershell
   tirfirewall engagement create `
     --client "Client Corp" `
     --project "Q1 Firewall Audit" `
     --id ENG-2027-01 `
     --authorized `
     --auth-ref "SOW-2027-04" `
     --approval-start "2027-01-01T00:00:00Z" `
     --approval-end "2027-03-31T23:59:59Z" `
     --activities "offline_config_audit" `
     --scope "10.0.0.0/8" `
     --asset-scope "FW-HQ-01" `
     --config-scope "Uploaded running configs"
   ```
3. **Check configuration readiness & parser coverage (M25)**:
   ```powershell
   tirfirewall readiness "examples\fortigate_enterprise.conf"
   ```
4. **Verify encrypted raw vault status** (encryption is **ON by default** via workspace `vault.key` or `TIRFIREWALL_VAULT_KEY`):
   ```powershell
   tirfirewall vault status
   ```
5. **Run assessment** (client name is derived automatically from `ENG-2027-01`; supplying a mismatched `--client` exits with code 1. Partial batch failure embeds failed assets on cover and exits with code **2**; total failure exits **1**):
   ```powershell
   tirfirewall assess "examples\fortigate_enterprise.conf" -e ENG-2027-01 --baseline enterprise_perimeter -f pdf,excel,html,csv,json -o "output"
   ```
   Copy the printed `ASM=...` value — that is your `<ASM_ID>` / `<BASELINE_ASM_ID>`. You can also retrieve it later with:
   ```powershell
   tirfirewall findings list -e ENG-2027-01
   ```
6. **Simulate hypothetical traffic flows (M29 — config-only, NOT live packet test)**:
   ```powershell
   tirfirewall simulate "examples\fortigate_enterprise.conf" --src 1.2.3.4 --dst 192.168.100.10 --protocol tcp --port 443 --in-zone WAN --out-zone DMZ
   # Use --dst-post-nat if passing an internal post-DNAT IP for pre-NAT-order devices (e.g. PAN-OS/Junos).
   ```
7. **Review findings, record manual controls & verify Quality Gate**:
   ```powershell
   tirfirewall evidence add -e ENG-2027-01 --title "SIEM receipt screenshot" --type screenshot --file "siem.png" --asset-id "<ASSET_ID>" --analyst "Alice"
   tirfirewall manual add -e ENG-2027-01 --asset-id "<ASSET_ID>" --control-id "CIS-FW-LOG-03" --title "Verify SIEM receipt" --status "PASS" --severity Medium --notes "Events confirmed" --analyst "Alice" --evidence-id "<EV_ID>"
   tirfirewall findings update "<ASM_ID>" FW-001 --status "In Progress" --owner "NetOps" --target-date "2027-02-15"
   tirfirewall findings risk-register -e ENG-2027-01
   tirfirewall quality "<ASM_ID>"
   ```
   Valid `FindingStatus`: `Identified`, `Open`, `Remediation Assigned`, `In Progress`, `Ready for Retest`, `Closed`, `Partially Closed`, `Reopened`, `False Positive`, `Accepted Risk` (requires `--approver` & `--expiry`), `Deferred`, `Not Applicable`.  
   Valid `ControlStatus`: `PASS`, `FAIL`, `PARTIAL`, `NOT APPLICABLE`, `NOT ASSESSED`, `MANUAL REVIEW`.  
   Valid `--baseline` profiles: `enterprise_perimeter`, `data_center`, `branch_office`, `internal_segmentation`, `cloud_perimeter`, `remote_access_vpn`, `waf`.
8. **Retest remediated config**:
   ```powershell
   tirfirewall retest "<BASELINE_ASM_ID>" "examples\fortigate_remediated.conf" --out-json "output\retest.json"
   ```
9. **Verify integrity & store backups/checkpoints OUTSIDE `output/`**:
   ```powershell
   tirfirewall evidence verify -e ENG-2027-01
   tirfirewall audit checkpoint --export "secure-backup\audit_checkpoint.json"
   tirfirewall audit verify-checkpoint "secure-backup\audit_checkpoint.json"
   tirfirewall db verify
   tirfirewall db backup "secure-backup\tirfirewall_backup.db"
   ```
10. **Generate final report (or launch authenticated read-only dashboard)**:
    ```powershell
    tirfirewall report ENG-2027-01 -f pdf,excel,html,csv,json -o "output"
    # Dashboard REFUSES to start without TIRFIREWALL_DASHBOARD_TOKEN; non-loopback requires TLS certs!
    $env:TIRFIREWALL_DASHBOARD_TOKEN = "<strong-random-token-min-16-chars>"
    tirfirewall dashboard --host 127.0.0.1 --port 8765
    ```

## 4. Key Management, Backup, Rotation & Recovery (S-02, S-03)

- **Default encryption**: Vault encryption is ON by default. If `TIRFIREWALL_VAULT_KEY` is unset, TIRfirewall creates a persistent `<workspace>/vault/vault.key` (`0o600` on POSIX) so closing your shell never strands encrypted configs.
- **Production recommendation**: Store `vault.key` (and `audit_ed25519.pem`) inside an OS keystore (Windows Credential Manager / DPAPI, macOS Keychain, Linux `secret-tool` / Vault) and maintain an encrypted offline escrow copy separate from `tirfirewall.db`.
- **Rotate vault key**: `tirfirewall vault rotate` atomically re-encrypts all `*.vault.enc` files.
- **Disabling encryption** (discouraged): Requires explicit `--allow-unencrypted-vault` and writes an audited `vault.unencrypted_override` event.

## 5. Signed Offline CVE Intelligence Updates

```powershell
# On connected signing host:
tirfirewall audit keygen --priv-key "keys\intel_ed25519.pem" --pub-key "keys\intel_ed25519.pub"
tirfirewall intel refresh
tirfirewall intel export-bundle "intel_bundle_2027_01.json" --priv-key "keys\intel_ed25519.pem"
# On air-gapped audit host:
tirfirewall intel import-bundle "intel_bundle_2027_01.json" --pub-key "keys\intel_ed25519.pub"
tirfirewall intel stats
```
Every PDF/Excel report prints the intelligence `data_date` and warns loudly if older than **30 days**.

## 6. Linux Equivalents, Troubleshooting & Secure Purge

- **Linux paths**: Replace `\` with `/`; e.g., `tirfirewall assess "examples/fortigate_enterprise.conf" -e ENG-2027-01 -o "output"`. Set `export TIRFIREWALL_DASHBOARD_TOKEN=...`.
- **Troubleshooting**: Run `tirfirewall doctor` for missing optional packages. If auto-detection fails, run `tirfirewall vendors` and pass `--vendor <id>`.
- **Retention & Secure Purge**: Delete completed client workspaces only after contractual delivery & retention approval. On Linux use `shred -u` on `vault.key`/`audit_ed25519.pem` before removing `.tirfirewall/`; on Windows/SSD rely on full-disk encryption (BitLocker) plus cryptographic erasure of `vault.key` before deleting the workspace folder.
