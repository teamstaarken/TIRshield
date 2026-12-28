# TIRdb Installation & Troubleshooting Guide

## 1. System Requirements
- **Operating Systems**: Windows 10/11/Server, Linux (Ubuntu, Debian, RHEL/Rocky), macOS
- **Python**: Python 3.11 or newer (`3.11`, `3.12`, `3.13`, `3.14`)
- **Memory / Disk**: 512 MB RAM minimum (2 GB recommended for large discovery sweeps); 150 MB disk space plus engagement evidence directory

## 2. Installation

### Standard / Offline Editable Install
```powershell
git clone <repo-url> TIRdb
cd TIRdb
pip install --no-build-isolation --no-deps -e .
```

### Online Install with Optional Native DBAPI Drivers
```bash
pip install -e ".[drivers,dev]"
```

### Docker Container Install
```bash
docker build -t tirdb:1.0.0 .
docker run --rm tirdb:1.0.0 doctor
```

## 3. Environment Configuration
Optional environment variables:
- `TIRDB_DB_PATH`: Override default SQLite state database location (`~/.tirdb/tirdb.db`).
- `TIRDB_VAULT_DIR`: Override encrypted credential vault directory (`~/.tirdb/vault`).
- `TIRDB_VAULT_PASSPHRASE`: Passphrase used for PBKDF2-HMAC-SHA256 vault key derivation (recommended in CI/shared hosts).

## 4. Troubleshooting

| Symptom | Cause | Resolution |
|---|---|---|
| `Target '...' is NOT in the engagement authorized target scope` | Target host/IP/path is missing from `authorized_targets` on an existing engagement | Add the target via `tirdb engagement create ... --targets ...` or use a dedicated engagement ID. |
| `Intrusive action requires explicit authorization` | `--allow-spray` or intrusive testing invoked without `--confirm-authorized` | Pass `--confirm-authorized` only after written client authorization is confirmed. |
| `Failed to decrypt credential vault` | `TIRDB_VAULT_PASSPHRASE` changed or `.master.key` rotated | Restore the matching `TIRDB_VAULT_PASSPHRASE` or re-store credentials via `tirdb engagement set-credential`. |
| PDF generation falls back to simplified ReportLab layout | OS Pango/Cairo native libraries for WeasyPrint are missing on Linux/Windows | Install GTK3/Pango runtime (`apt install libpango-1.0-0 libpangocairo-1.0-0 libcairo2`) or use HTML/Markdown reports. |
| `M03` / `M08` / `M12` status shows `Skipped` | Target lacks `--app-endpoint`, `--backup-path`, or `--source-path` | Provide the required target evidence flags for the specific module. |
