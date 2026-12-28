# TIRweb Version 1.0.0 — Self-Security Review & Hardening Report (§10)

**Target Audited:** TIRweb `1.0.0 (Production)` Application & Platform Server  
**Assessment Scope:** Full static code scan (`scripts/verification/verify_release.py`), Web UI HTTP server security testing (`tests/test_v1_release.py`), RBAC authorization validation, database integrity checks, and secret/evidence hygiene.

---

## 1. Security Review Summary

| Domain Reviewed | Verification Method | Result | Notes / Mitigation Verified |
|---|---|---|---|
| Hardcoded Credentials & Secrets | Static inspection across `tirweb/`, `rules/`, `samples/` | **PASS** | `samples/` uses explicit placeholder strings (`REPLACE_WITH_*_TOKEN`); live server defaults to `[]` users unless provisioned explicitly via `tirweb user` or `--admin-token`. |
| Authentication & Session Handling | Automated test suite + SHA-256 token hashing inspection | **PASS** | `TIRwebDatabase` stores SHA-256 digests (`token_hash`) via `hmac.compare_digest`-safe verification (`get_user_by_token`); plain tokens are never stored in SQLite. |
| RBAC Authorization Boundaries | Integration tests (`test_phase3_platform.py`, `test_v1_release.py`) | **PASS** | `viewer` (read-only), `analyst` (triage/ASM/manual-test), `admin` (trigger scans) strictly enforced on every `/api/*` endpoint. |
| SQL Injection Prevention | Query parameterization audit across `tirweb/platform/db.py` | **PASS** | 100% parameterized `?` SQLite queries across `assessments`, `findings`, `api_assets`, `schedules`, `schedule_runs`, and `users`. |
| Command Injection Prevention | `tirweb/dispatcher.py` + `verify_release.py` | **PASS** | Zero `shell=True` invocations (`subprocess.run` / `create_subprocess_exec` use argument arrays); static audit scans all `.py` files under `tirweb/`. |
| Unsafe Deserialization / Eval | Static scan via `verify_release.py` | **PASS** | Zero `eval()`, `exec()`, `pickle.load()`, or unsafe `yaml.load()` calls (`yaml.safe_load` exclusively). |
| Path Traversal (`POST /api/scans`) | Automated security test `test_security_headers_health_path_traversal_and_oversize_body` | **PASS (Fixed in v1.0.0)** | Checklist inputs supplied to `POST /api/scans` are canonicalized with `.resolve()` and must reside within `rules/`; `../etc/passwd` returns HTTP `400`. |
| HTTP Request DoS (`413 Payload Too Large`) | Automated security test in `test_v1_release.py` | **PASS (Fixed in v1.0.0)** | `TirwebPlatformServer` rejects bodies and `Content-Length` headers exceeding `10 MiB` (`MAX_REQUEST_BODY_BYTES`) with HTTP `413` and invalid lengths with `400`. |
| HTTP Security Headers (Clickjacking / MIME Sniffing / Caching) | Automated header assertions on `/api/health` and dashboard | **PASS (Fixed in v1.0.0)** | Sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` on `/api/*`. |
| Sensitive Evidence & Log Redaction | `test_api_assessment.py` & `tirweb/core/redaction.py` | **PASS** | Bearer tokens, `Authorization`, `Cookie`, `Set-Cookie`, API keys, and query tokens are masked prior to database persistence, CLI output, or HTML/PDF/JSON reporting. |
| Production Target Safety Guardrails | `test_phase2_workflows_ssrf.py` & `tirweb/core/safety.py` | **PASS** | Non-passive modes on `--env production` downgrade to `passive` automatically unless `--confirm-authorized` is explicitly passed; SSRF canary testing is disabled unless `--ssrf-callback-url` is provided. |

---

## 2. Remediations Implemented Prior to v1.0.0 Tag

1. **Added Checklist Path-Traversal Guard (`tirweb/platform/web_ui.py`):** Restricted `POST /api/scans` checklist resolution strictly to `RULES_ROOT_DIR` (`rules/`).
2. **Added Bounded Request Body Cap (`tirweb/platform/web_ui.py`):** Enforced `MAX_REQUEST_BODY_BYTES = 10 * 1024 * 1024` returning `413` for oversized payloads and `400` for malformed `Content-Length` headers.
3. **Hardened Web UI & API Response Headers (`tirweb/platform/web_ui.py`):** Emits `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `Cache-Control: no-store`.
4. **Added Verified SQLite Backup & Integrity Check (`tirweb/platform/db.py`):** `backup_to()`, `restore_from()`, and `get_stats()` enforce SQLite `PRAGMA integrity_check == 'ok'` during backup/restore operations.

---

## 3. Residual Risk & Deployment Recommendations

- **Localhost Default Binding:** `tirweb serve` binds `127.0.0.1` by default. When hosting for multi-analyst teams over an intranet, place `tirweb serve` behind a TLS-terminating reverse proxy (Nginx/Caddy/IIS with TLS 1.2+/1.3) since the built-in asyncio HTTP listener uses plain HTTP for lightweight local execution.
- **Unresolved Findings Status:** Zero Critical or High security vulnerabilities remain in TIRweb `1.0.0` itself.
