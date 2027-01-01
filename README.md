# TIRshield — Unified Orchestration Engine, Adapter Layer & Reporting Platform

**TIRshield** is a minimalist, offline-first 15-card security assessment workbench, orchestration engine, and unified reporting platform uniting all **15 isolated TIR ecosystem engines** without merging or rewriting their codebases.

---

## Integrated Engines (Isolated Workers via Adapter Layer)

| ID | Engine | Category | Mode | Local Setup |
| :--- | :--- | :--- | :--- | :--- |
| `tir` | **TIR** | Android APK / AAB / APKS | CLI subprocess | `TIR\venv` (`pip install -r requirements.txt`) |
| `tirweb` | **TIRweb** | Web & API / GraphQL / gRPC (OWASP WSTG v4.2) | CLI subprocess | `TIRweb\.venv` (`.\scripts\installation\install_windows.ps1`) |
| `tir_ios` | **TIRiOS** | iOS `.ipa` SAST (+ optional macOS DAST worker) | Hybrid (CLI / Remote HTTP) | `TIRiOS\.venv` (`pip install -e ".[dev]"`) |
| `tirwifi` | **TIRwifi** | Wi-Fi & Bluetooth / BLE | CLI subprocess | `TIRwifi\.venv` (`pip install -e .`) |
| `tirtcp` | **TIRtcp** | Thick Client, TIRnet & TIRad | CLI subprocess | `TIRtcp\.venv` (`pip install -r requirements.txt`) |
| `tirinfra` | **TIRinfra** | Infrastructure Posture (Net/OT/IoT) | CLI subprocess | `TIRinfra\.venv` (`pip install -e .`) |
| `tirfirewall` | **TIRfirewall** | Multi-Vendor Firewall & NSPM Audit (29 platforms) | CLI subprocess | `TIRfirewall\.venv` (`pip install -e .`) |
| `tirad` | **TIRad** | Active Directory & Internal Network | CLI subprocess | Zero-dep stdlib (optional `pip install --no-deps -e .`) |
| `tirllm` | **TIRllm** | Defensive LLM Security Testing | CLI subprocess | `TIRllm\.venv` (`pip install -e ".[dev]"`) |
| `tirai` | **TIRai** | Centralized AI Security Orchestrator | CLI subprocess | `TIRai\.venv` (`.\scripts\install.ps1`) |
| `tirdb` | **TIRdb** | Database Security Assessment | CLI subprocess | `TIRdb\.venv` (`pip install -e .`) |
| `tircloud` | **TIRcloud** | Cloud & IAM Posture | HTTP FastAPI service (`:8010`) | `TIRcloud\.venv` + `scripts\start_tircloud.ps1` |
| `tirscr` | **TIRscr** | Source Code Review (SAST/SCA/Secrets) | CLI subprocess | `TIRscr\.venv` (`pip install -r requirements.txt`) |
| `staarken_ai` | **staarken-ai** | Local Ollama / AAI Copilot & Triage | HTTP + Deterministic Offline Fallback | `staarken-ai\.venv` (`pip install -r requirements.txt`) + local Ollama |
| `siig` | **SIIG** | OSINT / External Footprint Recon | CLI subprocess | `SIIG\.venv` (`pip install -e ".[dev]"`) |

---

## Engine Virtual Environment Setup (One-Time, Windows PowerShell)

All 15 engines stay isolated in their own virtual environments. If any engine reports `missing_venv` in `scripts\check_engines.ps1`, run its setup block below:

```powershell
# TIRfirewall (Multi-Vendor Firewall & NSPM Audit — 29 registered platforms)
cd C:\1\research-tools\TIRshield\TIRfirewall
python -m venv .venv; .\.venv\Scripts\pip install -e .

# TIRad (Active Directory — zero mandatory pip dependencies)
cd C:\1\research-tools\TIRshield\TIRad
# Runs directly on Python 3.10+ stdlib; optional: python -m pip install --no-deps -e .

# TIRai (AI Security Orchestrator)
cd C:\1\research-tools\TIRshield\TIRai
.\scripts\install.ps1

# TIRllm (LLM Security)
cd C:\1\research-tools\TIRshield\TIRllm
python -m venv .venv; .\.venv\Scripts\pip install -e ".[dev]"

# TIRdb (Database Security)
cd C:\1\research-tools\TIRshield\TIRdb
python -m venv .venv; .\.venv\Scripts\pip install -e .

# TIRscr (Source Code Review / SAST / SCA / Secrets)
cd C:\1\research-tools\TIRshield\TIRscr
python -m venv .venv; .\.venv\Scripts\pip install -r requirements.txt

# TIRcloud (Cloud & IAM Posture FastAPI service)
# Note: includes 5 packages imported by TIRcloud/backend/app that are omitted from backend\requirements.txt
cd C:\1\research-tools\TIRshield\TIRcloud
python -m venv .venv
.\.venv\Scripts\pip install -r backend\requirements.txt azure-mgmt-network azure-mgmt-storage google-cloud-compute google-cloud-storage reportlab

# TIRinfra (Infrastructure Security Assessment Platform - rebuild if .venv references missing uv Python)
cd C:\1\research-tools\TIRshield\TIRinfra
Remove-Item -Recurse -Force .venv -ErrorAction SilentlyContinue
python -m venv .venv; .\.venv\Scripts\pip install -e .
```

> **Tip (Moved Engine Folders):** If you move an engine folder after creating its `.venv`, TIRshield automatically invokes `python.exe -m <module>` with `PYTHONPATH` pointing to the current folder so stale `.exe` launcher stubs and `.pth` paths do not break execution. If the base Python path inside `<engine>\.venv\pyvenv.cfg` no longer exists (`broken_venv`), update `home` and `executable` in `pyvenv.cfg` to your installed Python directory (or rebuild the `.venv`).

---

## Quick Start (Windows PowerShell)

```powershell
cd C:\1\research-tools\TIRshield

# 1. Optional: install TIRshield into its own venv (recommended)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev,pdf]"

# 2. Verify health across all 15 isolated engines
powershell -ExecutionPolicy Bypass -File scripts\check_engines.ps1

# 3. (Optional) Start TIRcloud API on http://127.0.0.1:8010 (separate terminal)
powershell -ExecutionPolicy Bypass -File scripts\start_tircloud.ps1

# 4. (Optional) Start local Ollama / staarken-ai for live AI triage narrative
#    If neither is running, TIRshield uses its clean-room deterministic offline fallback automatically.

# 5. Launch the single-input minimalist portal (http://127.0.0.1:8800)
powershell -ExecutionPolicy Bypass -File scripts\start_tirshield.ps1
```

### CLI Usage & Tests

```powershell
# Preview smart routing without running scans
python -m tirshield.cli route "Assess https://staging.example.com and run OSINT on example.com"

# Execute an offline OSINT run and export a standalone HTML report
python -m tirshield.cli run "Run offline OSINT reconnaissance on example.com" --format html --out report.html

# Run the automated pytest suite
python -m pytest -v --basetemp .pytest_tmp
```

### Safe Test Example Sites (For Authorized Practice & Verification)

Use only targets you own, have written authorization to test, or dedicated local training labs:

| Purpose | Safe Example Target |
| :--- | :--- |
| Benign HTTP / header / DNS baseline | `https://example.com` |
| API / staging placeholder | `https://api.example.com` / `https://staging.example.com` |
| Local OWASP Juice Shop (Web/API lab) | `http://127.0.0.1:3000` |
| Local OWASP crAPI (BOLA/IDOR/JWT lab) | `http://127.0.0.1:8888` |
| Local OWASP WebGoat (WSTG lab) | `http://127.0.0.1:8080/WebGoat` |

> **PowerShell 5.1 Note:** All `.ps1` scripts under `scripts\` are kept pure ASCII so Windows PowerShell 5.1 parses them cleanly regardless of code page.

---

## Optional macOS Worker Node (for TIRiOS Remote Dispatch)

Run on a macOS workstation with `tir-ios` installed:

```bash
export TIRSHIELD_WORKER_TOKEN="replace-with-strong-random-token"
python3 -m tirshield.worker_macos --host 0.0.0.0 --port 8791
```

Then configure Windows TIRshield:

```powershell
$env:TIRSHIELD_MACOS_WORKER_URL = "http://<macos-host>:8791"
$env:TIRSHIELD_MACOS_WORKER_TOKEN = "replace-with-strong-random-token"
```

---

## Environment Overrides

- `TIRSHIELD_WORKSPACE_ROOT` — Parent folder containing the 11 engine directories (default: repo root).
- `TIRSHIELD_DATA_DIR` — SQLite DB, uploads, reports, and hash-chained audit log directory (default: `tirshield_data/`).
- `TIRSHIELD_<ENGINE_ID>_DIR` / `_PYTHON` / `_EXE` — Per-engine directory or interpreter override (e.g. `TIRSHIELD_SIIG_PYTHON`).
- `OLLAMA_HOST` / `TIRSHIELD_OLLAMA_MODEL` — Local Ollama endpoint (default `http://127.0.0.1:11434`, `llama3:8b`).
- `TIRSHIELD_STAARKEN_AI_URL` — Local `staarken-ai` API URL (default `http://127.0.0.1:8000`).
- `TIRSHIELD_TIRCLOUD_URL` / `TIRSHIELD_TIRCLOUD_API_KEY` — Local `TIRcloud` API URL (default `http://127.0.0.1:8010`).
- `TIRSHIELD_OFFLINE_DEFAULT` — Default air-gapped mode (`true`).
