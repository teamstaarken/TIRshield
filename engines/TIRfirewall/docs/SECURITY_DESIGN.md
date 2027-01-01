# TIRfirewall v1.0.0 — Security Design & Threat Model

## Threat Surface & Controls

| Threat | Mitigation | Location |
|--------|------------|----------|
| XXE / Billion Laughs XML bomb | `defusedxml` (`forbid_dtd`, `forbid_entities`, `forbid_external`) | `tirfirewall/security/safe_io.py` |
| YAML deserialization / alias bomb | `yaml.SafeLoader` + byte, alias, and depth bounds | `tirfirewall/security/safe_io.py` |
| Zip-slip / Symlink / Decompression bomb | Confined path validation, POSIX symlink reject, file count, size & ratio caps | `tirfirewall/security/safe_io.py` |
| Path traversal | `Path.resolve().is_relative_to(base)` on workspace, vault, evidence, output | `tirfirewall/security/safe_io.py` |
| Credential / PSK / Private key leakage | Pre-redaction metadata extraction + immediate regex redaction before analysis/reports | `tirfirewall/security/redaction.py` |
| Raw backup exposure at rest | Isolated vault dir (`0o700`/`0o600` POSIX) + optional Fernet AES-128-CBC+HMAC encryption | `tirfirewall/security/vault.py` |
| SQL injection | 100% parameterized queries, FK enforcement, WAL mode | `tirfirewall/database/repository.py` |
| CSV / Excel formula injection (CWE-1236) | Prefixes leading `= + - @ \t \r` with `'` | `tirfirewall/security/sanitize.py` |
| PDF / HTML / SVG markup injection (XSS) | `xml.sax.saxutils.escape` for ReportLab, Jinja2 `autoescape=True`, HTML escape in SVG | `tirfirewall/security/sanitize.py` |
| Unauthorized live access / mutations | Mandatory `--authorized` + `--auth-ref`, scope allowlist, HTTP read-only verbs, SSH command allowlist | `tirfirewall/security/scope.py` |
| Audit log tampering | Append-only SHA-256 hash chain verified by `audit verify` | `tirfirewall/security/audit.py` |
| Cyclic object-group DoS | Visited-path set + max depth 32 + max items 50,000 | `tirfirewall/engines/rulebase/resolver.py` |
| AI prompt injection | Redaction + boundary delimiter wrapping + deterministic truth rule | `tirfirewall/integrations/ai_assistant.py` |
| Unauthenticated dashboard exposure | Default `127.0.0.1` bind, strict CSP (`script-src 'none'`), read-only GET endpoints | `tirfirewall/dashboard/app.py` |
