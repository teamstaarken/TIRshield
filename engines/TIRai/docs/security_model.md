# TIRai v1.0.0 — Security, Governance & Evidence Protection Model

## 1. Pre-Flight Authorization Gate (Fail-Closed)
Every `AssessmentRun` transitions `draft → preflight` and is rejected (`blocked`) unless:
- An `Authorization` exists for the same engagement with `status == active`.
- Current UTC time is within `[valid_from, valid_until]`.
- Every enabled engine ID appears in `approved_engines`.
- Requested budget (`max_requests`, `max_tokens`, `max_estimated_cost_usd`, `max_concurrency`, `max_turns`, `max_wall_seconds`, `max_rps`) does not exceed the authorized ceiling.
- Every pre-flight approval and block emits a hash-chained audit event.

## 2. Scope Allowlist & SSRF Protection (`DefaultScopeGuard`)
- Permits `http://` and `https://` only; rejects embedded URL credentials (`user:pass@host`).
- Resolves hostnames before opening any socket and checks **all** resolved IPs.
- **Hard-denied regardless of allow rules:** `169.254.0.0/16`, `100.100.100.200/32`, `fd00:ec2::254/128`, `fe80::/10`, `0.0.0.0/8`, `::/128`.
- Explicit deny rules always supersede allow rules.
- Private non-loopback IPs require explicit `CIDR` allow rules; public IPs under `approved_egress` require explicit host/CIDR allow rules.
- `HttpConnectivityProbe` sets `follow_redirects=False` to block redirect-based SSRF bounces.

## 3. Out-of-Process Sandbox & `CountingProxy`
- Engine workers run in isolated subprocesses with a **minimal allowlisted environment** (`build_sanitized_env`) preventing leakage of core credentials (`TIRAI_MASTER_KEY`, `TIRAI_API_TOKEN`, cloud keys).
- Worker traffic routes through loopback `CountingProxy` bound to one pre-approved target origin:
  - Rejects absolute-URL forwarding (`403`).
  - Enforces hard `max_requests` / `max_tokens` (`429` + cooperative kill-switch) and `max_rps`.
  - Injects real upstream auth headers inside the core process so workers receive only `TIRAI_PROXY_PLACEHOLDER`.
- Timeout / kill-switch terminates the entire worker process tree (`taskkill /F /T` on Windows; process-group `SIGTERM`→`SIGKILL` on POSIX).

## 4. Secrets, Evidence Vault & Redaction
- **No plaintext secrets in DB, configs, logs, or reports.** Targets store `SecretRef` URIs (`env://`, `vault://`, `keyring://`).
- Local `vault://` secrets and all Evidence Vault artifacts use **AES-256-GCM** (`TIRV1` header + 12-byte random nonce + GCM tag) with `AAD` bound to context (`key_id|execution_id|sha256` for evidence; `alias` for secrets).
- SHA-256 digests are recomputed on every read; tampering, wrong key, cross-execution swap, and path traversal (`../`) all fail closed and record `evidence.integrity_failure`.
- `DefaultRedactor` strips Anthropic/OpenAI/Google/AWS/GitHub keys, JWTs, Bearer tokens, generic key=value credentials, and PEM private keys prior to storing excerpts, logs, audit payloads, and reports.

## 5. Tamper-Evident Audit Log
- `audit_events` chains each row via SHA-256 (`prev_hash → event_hash`) over canonical JSON from `GENESIS_HASH` (`0 * 64`).
- `verify_chain()` detects altered payloads, modified actions/actors, or broken/missing links.

## 6. RBAC Matrix

| Operation | `admin` | `lead_assessor` | `assessor` | `reviewer` | `viewer` |
|---|---|---|---|---|---|
| Read engagements, runs, findings, reports | Yes | Yes | Yes | Yes | Yes |
| Register targets, validate, run assessments, correlate | Yes | Yes | Yes | No | No |
| Submit Tier-3 human reviews | Yes | Yes | No | Yes | No |
| Generate reports | Yes | Yes | No | Yes | No |
| Create engagements/authorizations, override risk, verify audit/evidence | Yes | Yes | No | No | No |

## 7. Output & API Hardening
- **HTML reports & Operator UI:** 100% `html.escape(..., quote=True)` XSS escaping; zero external CDN/font/script requests.
- **CSV exports:** Formula-injection prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`) neutralized with leading `'`.
- **Report downloads:** `Path.resolve().is_relative_to(reports_dir.resolve())` blocks arbitrary file read.
- **API auth:** Constant-time `hmac.compare_digest` bearer-token comparison; loopback-only default bind (`127.0.0.1`).
