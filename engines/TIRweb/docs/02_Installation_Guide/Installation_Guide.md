# TIRweb Version 1.0.0 — Installation & Deployment Guide

**Product:** TIRweb — Unified Web Application & API Security Assessment Platform  
**Version:** 1.0.0 (`Production`)  
**Supported OS:** Windows 10/11 (x64), Linux (Ubuntu 22.04+ / Debian 12+ / RHEL 9+), macOS 13+  
**Container Support:** Docker / OCI Multi-Stage Image (`Dockerfile`)

---

## 1. System & Hardware Requirements

| Component | Minimum Specification | Recommended Specification |
|---|---|---|
| CPU | 2 vCPU (x86_64 or ARM64) | 4+ vCPU |
| RAM | 4 GB | 8 GB (for parallel multi-role API + PDF rendering) |
| Disk Space | 1 GB free | 5 GB free (for SQLite evidence history, SARIF, HTML/PDF reports) |
| Python Runtime | Python 3.11+ | Python 3.12 or 3.14 (64-bit) |
| Network Access | Offline-capable for HTML/JSON/SARIF/CSV & local targets; HTTP/S to target under test | Intranet / Staging access or Docker bridge to authorized target |

### Optional External Binaries
`TIRweb` executes 24+ native Python/HTTPx web probes plus full REST, GraphQL, gRPC, WebSocket, and Workflow security modules **without external tools**. Installing the optional external scanners unlocks deep TLS cipher enumeration, SCA/SBOM scans, and Nuclei template checks:

- **nuclei** — Template DAST scanner (`nuclei_bola`, `nuclei_bfla`, `nuclei_injection`, `nuclei_ssrf`)
- **trivy** — Dependency SCA & SBOM vulnerability scanner (`trivy_sca`)
- **testssl.sh** (Linux/macOS/WSL) — Deep TLS cipher & protocol analyzer (`testssl`)
- **WeasyPrint GTK3/Pango Libraries** — Required only for native `.pdf` export (`HTML`, `JSON`, `SARIF`, and `CSV` work on every OS out of the box)

---

## 2. Option A: Windows 10/11 Automated Installation

Run PowerShell from the repository root (`TIRweb/`):

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\installation\install_windows.ps1
```

What `install_windows.ps1` does automatically:
1. Verifies Python `>= 3.11` is available on `PATH`.
2. Creates an isolated virtual environment at `.venv\`.
3. Installs TIRweb in editable/production mode with development verification packages (`pip install -e ".[dev]"`).
4. Runs `tirweb version`, `tirweb doctor`, and validates all three default YAML rulesets (`tirweb_checklist_v1.yaml`, `tirweb_wstg_v42_full.yaml`, `tirweb_api_v1.yaml`).

### Manual Windows Verification

```powershell
.\.venv\Scripts\tirweb.exe --version
.\.venv\Scripts\tirweb.exe doctor
```

Expected version output:

```text
TIRweb
Version: 1.0.0
Release Type: Production
```

---

## 3. Option B: Linux / macOS Automated Installation

Run from the repository root (`TIRweb/`):

```bash
chmod +x scripts/installation/install_linux.sh
./scripts/installation/install_linux.sh
```

To enable native PDF generation via WeasyPrint on Debian/Ubuntu Linux, ensure system Pango/Cairo packages are installed:

```bash
sudo apt-get update && sudo apt-get install -y \
  libpango-1.0-0 libpangocairo-1.0-0 libgdk-pixbuf-2.0-0 libcairo2 libffi-dev
```

---

## 4. Option C: Docker Container Deployment (All Tools Included)

The production `Dockerfile` packages Python 3.12, WeasyPrint, `nuclei`, `trivy`, `testssl.sh`, and `TIRweb 1.0.0` into a single non-root container (`tirweb`):

```bash
docker build -t tirweb:1.0.0 .
docker run --rm tirweb:1.0.0 --version
docker run --rm tirweb:1.0.0 doctor
```

Running an authorized assessment inside Docker with persistent SQLite database and report output mounted:

```bash
docker run --rm -v "$(pwd)/reports:/app/reports" tirweb:1.0.0 \
  scan \
  --target https://staging.example.in \
  --checklist rules/tirweb_api_v1.yaml \
  --client "Enterprise FinTech" \
  --out /app/reports/audit_report.html \
  --db /app/reports/tirweb.db
```

---

## 5. Offline (Air-Gapped) Installation

1. Download or transfer wheel dependencies on an online build workstation:
   ```bash
   pip download -r requirements.txt -d ./wheelhouse
   pip download . --no-deps -d ./wheelhouse
   ```
2. Copy `TIRweb/` and `./wheelhouse/` to the air-gapped assessment laptop.
3. Install offline:
   ```bash
   python -m venv .venv
   # Activate .venv, then:
   pip install --no-index --find-links=./wheelhouse -e . --no-build-isolation
   ```
4. All standalone HTML reports, JSON/SARIF/CSV exports, OpenAPI/GraphQL/Proto/HAR file parsing, and local SQLite posture dashboards run **100% offline** with zero internet requests.

---

## 6. Post-Installation Starter Configuration

Generate ready-to-edit YAML configuration templates for authentication, multi-role test identities, OpenAPI specs, and business logic workflows:

```bash
tirweb init-config --out-dir ./my_assessment_configs
```

Files created:
- `auth_sample.yaml` — Primary HTTP headers, Bearer token, cookies, and OAuth2 client-credentials configuration.
- `identities_sample.yaml` — Multi-role BOLA/BFLA matrix (`user_alice`, `user_bob`, `manager`, `admin`).
- `openapi_sample.yaml` — Sample OpenAPI 3.0.3 API specification.
- `workflow_sample.yaml` — Multi-step stateful business logic test sequence (`banking_transfer.yaml`).

---

## 7. Security Configuration Before First Production Run

Before exposing `tirweb serve` on any shared network interface or running assessments against live targets:

1. **Always bind `tirweb serve` to `127.0.0.1` (default)** or place it behind an organization TLS reverse proxy (Nginx/Caddy) if shared across a LAN.
2. **Bootstrap strong RBAC credentials** before launching the server:
   ```bash
   tirweb user --db tirweb.db --add lead_admin --role admin --token "CHANGE-TO-LONG-RANDOM-SECRET"
   tirweb user --db tirweb.db --add qa_analyst --role analyst --token "CHANGE-TO-ANALYST-SECRET"
   tirweb user --db tirweb.db --add audit_viewer --role viewer --token "CHANGE-TO-VIEWER-SECRET"
   ```
3. **Never commit credentials**: Keep real tokens in environment variables (`TIRWEB_BEARER_TOKEN`) or excluded temporary files outside Git.
4. **Verify backups** before database upgrades or long campaigns using `tirweb db --backup`.
