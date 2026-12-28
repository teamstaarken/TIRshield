# TIRinfra — End-User Operational Manual

## 1. Standard 10-Step Assessment Workflow

1. **Initialize Engagement:** `tirinfra engagement create --id ENG-2026-01 --client "Client" --name "Annual Infra Audit" --auth-ref "ROE-123"`
2. **Prepare & Validate Scope (`scope.yaml`):**
   ```powershell
   tirinfra scope validate --file scope.yaml
   ```
   Active modes (`discovery`, `safe`, `authenticated`, `controlled_validation`) require `authorization.approved: true`, `authorization.ticket_id`, and a valid UTC date window.
3. **Discover & Fuse Assets (Passive-First):**
   ```powershell
   tirinfra discovery --scope scope.yaml --inventory assets.xlsx --nmap scan.xml --arp arp.csv
   ```
   Add `--local-arp` to read the local OS ARP neighbor cache passively. Only pass `--active` with an explicitly authorized non-passive scope.
4. **Review Classification & Apply Manual Overrides:**
   ```powershell
   tirinfra assets list --engagement ENG-2026-01
   tirinfra assets classify --asset-id AST-XXXXXXXXXX --category biometric
   ```
5. **Audit Offline Config Exports (Recommended Safest Depth):**
   ```powershell
   tirinfra config audit --engagement ENG-2026-01 --asset 10.20.1.2 --file core-rtr-01.cfg
   ```
6. **Run Assessment Orchestrator:**
   ```powershell
   tirinfra assess --engagement ENG-2026-01 --profile passive --flows flows.csv --policy policy.yaml
   ```
   Add `--run-id RUN-01 --resume` to safely resume interrupted runs. Drop a file named `STOP` inside `.tirinfra/` or `.tirinfra/engagements/<ENG-ID>/` to trigger an immediate graceful kill-switch abort.
7. **Inspect Findings, Segmentation & Drift:**
   ```powershell
   tirinfra findings list --engagement ENG-2026-01 --severity critical
   tirinfra segmentation --engagement ENG-2026-01
   tirinfra drift --engagement ENG-2026-01
   ```
8. **Generate Reports (All 5 Formats + Evidence Manifest):**
   ```powershell
   tirinfra report generate --engagement ENG-2026-01 --format all
   ```
9. **Remediation & Retesting:**
   ```powershell
   tirinfra retest --engagement ENG-2026-01 --finding-id FND-XXXX --status "In Progress" --actor "netsec"
   tirinfra retest --engagement ENG-2026-01 --finding-id FND-XXXX --status "Risk Accepted" --expires-at 2027-03-31 --comment "Compensating ACL"
   tirinfra retest --engagement ENG-2026-01
   ```
10. **Backup & Audit Verification:**
    ```powershell
    tirinfra database backup
    tirinfra audit verify
    ```

## 2. Offline Intelligence Updates (M19)

Check active pack status:
```powershell
tirinfra update status
```
Install an Ed25519-signed offline bundle:
```powershell
tirinfra update install --bundle intel-2027.01.zip --pubkey-hex <TRUSTED_ED25519_PUBKEY_HEX>
```
Roll back to a prior verified version:
```powershell
tirinfra update rollback --package-id tirinfra-intel-core --version 2026.12.1
```

## 3. Running the Air-Gapped Dashboard & API

Provision an API key for mutating operations (`assess`, `retest`), then launch locally:
```powershell
tirinfra api-key create --role analyst --owner "Staarken Analyst"
tirinfra serve --host 127.0.0.1 --port 8420
```
Open `http://127.0.0.1:8420` in your browser. Zero internet access required.
