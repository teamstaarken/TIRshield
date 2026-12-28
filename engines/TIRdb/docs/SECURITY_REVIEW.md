# TIRdb Internal Security Review Summary

## 1. Credential Protection
- Credentials entered via `tirdb engagement set-credential` or `tirdb assess --username/--password` are encrypted via PBKDF2-HMAC-SHA256 (200,000 iterations) + Fernet authenticated encryption inside `~/.tirdb/vault/`.
- The SQLite database stores only opaque `secret_ref` identifiers — never plaintext passwords.
- `SecretRedactor` scrubs DSNs (`scheme://user:pass@host`), `password=...`, `pwd=...`, tokens, and PEM private keys before writing to SQLite, `audit_log.jsonl`, evidence artifacts, or generated reports.

## 2. Internal Injection & File Safety
- **SQL Injection Prevention**: `TIRdbStorage` executes all SQLite queries using strictly parameterized `?` placeholders and `PRAGMA` table identifiers validated/quoted safely.
- **Command Injection Prevention**: External OS helpers (e.g., Windows `icacls`) are invoked with `subprocess.run([...], shell=False)` using explicit argument arrays; user payloads are never interpolated into shell strings.
- **Path Traversal & File Handling**: Evidence IDs are sanitized before path creation and all evidence paths reside under the configured engagement evidence directory.
- **Update Integrity**: Offline CVE intelligence bundles exported by `tirdb intel export` include a SHA-256 envelope verified strictly by `tirdb intel import` prior to database ingestion.
- **Read-Only Guardrails**: `PayloadSafetyValidator` blocks destructive SQL (`DROP`, `DELETE`, `TRUNCATE`, `ALTER`, `INSERT`, `UPDATE`, `SHUTDOWN`) and NoSQL (`dropDatabase`, `deleteMany`, `remove`) payloads by default.
