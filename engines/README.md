# Engine Snapshots (`engines/`)

Clean snapshots of the 5 engines whose standalone `github.com/Vj/*` remotes are currently unreachable/unavailable:

- `engines/SIIG` (from `SIIG/`)
- `engines/TIR` (from `TIR/`)
- `engines/TIRiOS` (from `TIRiOS/`)
- `engines/TIRtcp` (from `TIRtcp/`)
- `engines/TIRweb` (from `TIRweb/`)

Excluded from every snapshot: nested `.git`, `.venv`/`venv`, `.env*` secrets, SQLite DBs, PDFs, SARIFs, logs, caches, binaries (`.apk`/`.ipa`/`.exe`/`.dll`/`.pcap`/`.etl`), and generated client reports.

> **Runtime Note:** TIRshield continues executing all 11 isolated engines from their root workspace folders (`<repo>/<ENGINE>/`) with their own virtual environments. To run a snapshot on another workstation, copy the folder back to the workspace root and create its `.venv` per `README.md`.
