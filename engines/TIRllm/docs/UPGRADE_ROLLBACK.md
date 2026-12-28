# Installation, Upgrade, Rollback & Recovery Guide

## Installation (Windows / Linux / macOS)
```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
tirllm doctor
```
*Note:* Python CLI/API targets Windows, Linux, and macOS desktop/server environments. Mobile OS (iOS/Android) cannot host FastAPI/CLI assessment runtimes natively.

## Upgrading Safely
1. Back up your SQLite database and evidence store before upgrading:
   - `cp tirllm.db tirllm.db.bak` (or PowerShell `Copy-Item tirllm.db tirllm.db.bak`)
   - Archive `evidence_store/`.
2. Install the new version (`pip install -e .`).
3. Run `tirllm doctor --db tirllm.db` to apply pending idempotent SQLite migrations (`v1`→`v6`).
4. Optional extras:
   - Vector DB clients (`qdrant-client`, `psycopg`): `pip install -e ".[vectordb]"` (`chromadb` is used natively when installed).
   - Browser chatbot DOM checks: `pip install -e ".[browser]" && playwright install chromium`.
5. Keep Ed25519 private signing keys (`keys/*_private.pem`) outside SQLite and version control.

## Rollback & Recovery
1. Restore the backup database (`tirllm.db.bak` → `tirllm.db`) if an upgrade must be reverted.
2. Verify evidence integrity with `tirllm verify-evidence --run-id <RUN_ID> --evidence-dir evidence_store`.
3. Never edit stored `.json` or `.sha256` evidence files manually.
