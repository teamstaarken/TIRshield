# TIRai v2.0.0 — Production Deployment, Operations & Recovery Guide

## 1. Installation & Database Migration

```powershell
# Core environment
pip install -e ".[security,api,reporting,policies,dev]"
# Optional multimodal extras (zero mandatory ML downloads in core)
pip install -e ".[multimodal]"
# Initialize / migrate database (28 tables across 0001 + 0002)
python -m tirai init-db
# Export canonical JSON Schemas (14 files)
python -m tirai export-schemas
```

For PostgreSQL 16, set `TIRAI_DATABASE_URL=postgresql+psycopg://...` and run `python -m tirai init-db`.

## 2. Multi-User RBAC API & Operator Console

For dual-review approval (`High`/`Critical` confirmations require two distinct reviewers), configure `TIRAI_API_TOKENS` as comma-separated `username:role:token` entries:

```powershell
$env:TIRAI_API_TOKENS = "lead1:lead_assessor:<strong-random-token-1>,rev2:reviewer:<strong-random-token-2>"
python -m tirai serve --host 127.0.0.1 --port 8080
```

Single-token `TIRAI_API_TOKEN` remains supported for local single-operator sessions. Non-loopback binding requires `--allow-remote`.

## 3. Backup & Fail-Closed Restore

```powershell
# Consistent SQLite backup API + encrypted vault copy + SHA-256 manifest
python -m tirai backup --output .\backups\2026-12-31 --db-path .\.tirai\tirai.db --vault-dir .\.tirai\vault

# Verifies EVERY SHA-256 digest before touching the target directory (fails closed on tampering)
python -m tirai restore --backup-dir .\backups\2026-12-31 --target-dir .\restored
```

## 4. Evidence Vault Master-Key Rotation

```powershell
python -m tirai rotate-key --old-key-file .\.tirai\master.key --new-key-file .\.tirai\master_v2.key --vault-dir .\.tirai\vault
python -m tirai verify-evidence --key-file .\.tirai\master_v2.key
```

Every encrypted artifact is decrypted, re-encrypted under the new AES-256-GCM key, round-trip verified against its original SHA-256 digest, updated in `raw_artifacts`, and logged as `vault.key_rotated`.

## 5. Audit Hash-Chain Checkpointing & Verification

```powershell
python -m tirai verify-audit
python -m tirai audit-checkpoint --output .\checkpoints\audit_tip.json
```

Store checkpoint files outside the host database (e.g., WORM object storage) to detect full-chain rewrite attempts.

## 6. Air-Gapped / Zero-Egress Enforcement Notes

- `SubprocessSandbox` isolates `HOME`, `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `XDG_CONFIG_HOME`, and `XDG_CACHE_HOME` inside per-execution `_sandbox_home`.
- `CountingProxy` enforces ephemeral bearer authentication (`401`), prefix/traversal/backslash locks (`403`), optional `upstream_guard` SSRF checks, JSON + SSE token accounting, cost caps, and 16 MiB response caps (`502`).
- Promptfoo sets `PROMPTFOO_DISABLE_TELEMETRY/UPDATE/REMOTE_GENERATION` flags; strict zero-egress compliance still requires OS or container firewalling due to Promptfoo's one-time opt-out beacon.

## 7. SBOM & License Register Regeneration

```powershell
python scripts\generate_sbom.py
```

Outputs `sbom/tirai_v2_sbom.json` and `docs/third_party_licenses.md` across core Python plus all three isolated engine lockfiles.
