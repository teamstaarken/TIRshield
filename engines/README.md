# Engine Snapshots (`engines/`)

Clean snapshots of **all 12 integrated TIR ecosystem engines** so `teamstaarken/TIRshield` is self-contained and easy to maintain/backup from a single repository:

- `engines/SIIG` — OSINT & External Footprint Recon
- `engines/TIRwifi` — Wi-Fi & Bluetooth / BLE
- `engines/TIRcloud` — Cloud & IAM Posture
- `engines/TIRdb` — Database Security Assessment
- `engines/TIRscr` — Source Code Review (SAST / SCA / Secrets)
- `engines/TIRweb` — Web & API / GraphQL
- `engines/TIR` — Android APK / AAB Security
- `engines/TIRiOS` — iOS IPA Security
- `engines/TIRtcp` — Thick Client, TIRnet & TIRad
- `engines/TIRinfra` — Infrastructure Posture (Net / OT / IoT)
- `engines/TIRllm` — Defensive LLM Security
- `engines/staarken-ai` — Local Ollama / AAI Report Copilot

Excluded from every snapshot: nested `.git`, `.venv`/`venv`, `node_modules`, `.env*` secrets (keeping `.env.example`), SQLite DBs, `qdrant_data/`, runtime `data/`/`storage/`/`db_cache/`, PDFs, SARIFs, logs, caches, binaries (`.apk`/`.ipa`/`.exe`/`.dll`/`.pcap`/`.etl`/model weights), and generated client reports.

> **Runtime Note:** TIRshield executes each engine isolated in its own virtual environment from the workspace root (`<repo>/<ENGINE>/`) or from `engines/<ENGINE>/` if you set `TIRSHIELD_<ENGINE_ID>_DIR` (e.g., after a fresh clone on another machine, copy the folders under `engines/` to the repo root or set `TIRSHIELD_WORKSPACE_ROOT` to `engines/` and create each tool's `.venv` per `README.md`).
