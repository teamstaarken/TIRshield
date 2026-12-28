# TIRweb Version 1.0.0 — Troubleshooting & Diagnostics Guide

**Product:** TIRweb (`Version 1.0.0 — Production`)  
**Scope:** Common installation, authentication, probe, reporting, database, and server errors with exact resolutions.

---

## 1. Quick Diagnostic Triage (`tirweb doctor`)

Before investigating any issue manually, run:

```bash
tirweb --version
tirweb doctor
```

Check the output columns:
- **Python Runtime:** Must show `READY` (Python 3.11+).
- **Native HTTPx Probe Suite:** Always `READY` after package installation.
- **WeasyPrint PDF Engine:** Shows `READY` if GTK3/Pango is available, or `HTML-ONLY` if system libraries are absent.
- **External CLIs (`nuclei`, `trivy`, `testssl.sh`):** Optional. `MISSING` does not stop TIRweb; native Python HTTPx probes execute automatically.

---

## 2. Common Issues & Exact Fixes

### Issue 1: `ModuleNotFoundError: No module named 'tirweb'` or `'typer'`
- **Cause:** Running system Python instead of the project virtual environment `.venv`.
- **Resolution:** Activate `.venv` or invoke `.venv\Scripts\tirweb.exe` (Windows) / `./.venv/bin/tirweb` (Linux/macOS), or re-run `pip install -e .`.

### Issue 2: `tirweb report --out report.pdf` outputs HTML with `[yellow]` fallback note
- **Cause:** WeasyPrint native PDF library could not load OS GTK3/Pango shared libraries (`HTML-ONLY` in `tirweb doctor`).
- **Resolution:**
  - Use the standalone HTML report directly (100% self-contained) or print to PDF from Edge/Chrome (`Ctrl+P` -> Save as PDF).
  - Or on Debian/Ubuntu, install `libpango-1.0-0 libpangocairo-1.0-0 libgdk-pixbuf-2.0-0 libcairo2`.
  - Or run TIRweb using the official `Dockerfile`, which bundles all GTK/Pango dependencies.

### Issue 3: Production Scan Automatically Downgraded to `passive`
- **Symptom:** Running `tirweb scan --env production --mode safe_active` logs a safety downgrade and executes only passive checks.
- **Cause:** Intended **SafetyGuard** protection prevents accidental intrusive testing on production systems without formal authorization sign-off.
- **Resolution:** Obtain documented authorization and add BOTH flags:
  ```bash
  --env production --engagement-id CRQ-2026-1042 --confirm-authorized
  ```

### Issue 4: Differential BOLA / BFLA Checks Report `SKIPPED` or `INCONCLUSIVE`
- **Symptom:** `API-IAM-001` or `API-IAM-002` reports insufficient identities.
- **Cause:** Only one or zero authenticated identities were provided, so cross-user comparison could not execute safely.
- **Resolution:** Supply either `--secondary-auth-file` OR a complete `--identities identities.yaml` defining at least `user_alice`, `user_bob`, and `admin` tokens plus `owned_ids`.

### Issue 5: Self-Signed TLS Certificate Error (`CERTIFICATE_VERIFY_FAILED`)
- **Symptom:** Probes fail against an internal staging or UAT target with a self-signed or private CA certificate.
- **Resolution:**
  - Preferred: Provide your organization root CA PEM: `--ca-bundle /path/to/corp_root_ca.pem`
  - Staging lab only: Pass `--insecure` (`-k`) to bypass TLS certificate chain validation.

### Issue 6: Out-of-Scope Host Blocked by Scope Guard
- **Symptom:** Redirected endpoint or secondary microservice host is skipped by probes.
- **Cause:** Strict scope enforcement (`--strict-scope`, default `True`) blocks hosts different from `--target` URL hostname.
- **Resolution:** Explicitly whitelist the authorized companion hostname with `--allow-host api-auth.example.in` (repeatable).

### Issue 7: `400 Invalid checklist path` on `POST /api/scans`
- **Symptom:** Remote scan trigger via Web UI API returns HTTP `400`.
- **Cause:** v1.0.0 path-traversal hardening restricts Web UI checklist selection to YAML files located strictly within `rules/`.
- **Resolution:** Pass a valid relative checklist inside `rules/`, e.g., `"checklist": "rules/tirweb_api_v1.yaml"`.

### Issue 8: `401 Unauthorized` or `403 Forbidden` on `tirweb serve`
- **Symptom:** Browser or API client cannot triage findings or launch scans.
- **Resolution:**
  1. Ensure `Authorization: Bearer <token>` header is sent.
  2. Verify the user's RBAC role via `tirweb user --db tirweb.db --list`:
     - `viewer`: read dashboard, findings, exports (`GET` only).
     - `analyst`: viewer + triage findings, register ASM assets, run `manual-test`.
     - `admin`: analyst + launch `POST /api/scans`.

### Issue 9: SQLite Database Corruption or Accidental Triage Overwrite
- **Resolution:**
  1. Inspect table counts and integrity first:
     ```bash
     tirweb db --db tirweb.db --stats
     ```
  2. Restore from your latest verified backup:
     ```bash
     tirweb db --db tirweb.db --restore backups/tirweb_last_good.db
     ```

### Issue 10: Windows Pytest / Temp Directory Symlink `PermissionError`
- **Symptom:** Running `pytest` manually on restricted Windows shells fails creating `%TEMP%\pytest-current`.
- **Resolution:** Always pass a local temp directory:
  ```powershell
  .\.venv\Scripts\python.exe -m pytest -v --basetemp=.\.pytest_tmp
  ```
