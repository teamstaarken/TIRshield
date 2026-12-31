# TIRai v1.0.0 — Production Release Notes

**Release Date:** 2026-12-30  
**Ecosystem:** Staarken / TIR  
**Version:** `1.0.0`

## Highlights

TIRai v1.0.0 consolidates Phases 1–6 into a clean, modular, engine-independent AI Security Assessment and LLM Penetration Testing platform leveraging established open-source engines without duplicating their internal capabilities.

### Capabilities Included
1. **Engine-Independent Hexagonal Core** (`domain`, `contracts`, `ports`, `application`) with AST-enforced import boundaries and zero engine dependencies in core `pyproject.toml`.
2. **Engine-Independent Target Spec (`tirai.target/1.0.0`)** with `SecretRef` (`env://`, `vault://`, `keyring://`), non-destructive `HttpConnectivityProbe`, loopback `LocalMockTarget`, and validation freshness gating.
3. **Three Isolated Production Adapters + Reference & Template:**
   - NVIDIA Garak `v0.18.0` (`.venvs/garak`, Python 3.12, streaming `.report.jsonl` parser)
   - Promptfoo `0.128.0` (`engines/promptfoo`, Schema v3 parser with red-team semantic inversion & offline plugin guard)
   - Microsoft PyRIT `1.2.1` (`.venvs/pyrit`, Python 3.12, `SQLiteMemory`, multi-turn transcript fidelity)
   - Zero-dependency `mock_reference` adapter and `src/tirai/adapters/_template/` extensibility proof
4. **Governed Out-of-Process Execution:** `SubprocessSandbox` (sanitized env, process-tree kill-switch) + loopback `CountingProxy` (hard request/token/RPS ceilings & core-side header injection).
5. **Immutable Evidence Vault & Audit Chain:** AES-256-GCM encryption with AAD binding, SHA-256 verification, deterministic secret redaction, and hash-chained `audit_events`.
6. **Three-Tier Verification, Correlation & Risk:** `CorrelationEngine` (exact + template + optional offline embedding hook + manual merge/split/mark-not-duplicate), `RiskAssessmentService` (`tirai.risk/1.0.0`), and `VerificationService` (Tier-2 auto replay + Tier-3 RBAC & dual review).
7. **TIR Common Reporting Bridge & Multi-Format Renderers:** Frozen `tir.report/1.0.0` snapshots exported to `tir_json`, zero-CDN XSS-escaped `html`, `sarif` (`2.1.0`), formula-safe `csv`, and `markdown`.
8. **REST API, Zero-CDN Operator Web UI & CLI:** FastAPI with bearer-token RBAC, loopback-default `tirai serve`, and full Typer CLI.
9. **Database & Deployment:** 21 portable SQLAlchemy 2.0 tables with Alembic migration `0001_initial_core` (SQLite WAL default + PostgreSQL 16+ ready), cross-platform install scripts, Docker Compose option, complete documentation, and reproducible sample assessment bundle.

## Known Operational Notes
- **Promptfoo air-gap beacon:** Set OS/container egress firewalling when zero outbound packets are required (`PROMPTFOO_DISABLE_TELEMETRY=1` is always set automatically).
- **Garak `v0.18.0` CLI alias notice:** Garak prints a non-fatal deprecation warning for a legacy alias (`0.15.1.pre1`); execution completes cleanly and is tracked for future minor-version alignment.
- **Starlette TestClient warning:** Upstream `httpx` deprecation notice appears only in dev test output; runtime functionality is unaffected.
- **Staarken / TIR internal report schema binding:** Customize `TIRCommonReportBridge.transform_for_tir()` once the internal schema spec is provided.
