# Changelog

All notable changes to **TIRweb** are documented in this file.

## [1.0.0] - 2026-12-05 — First Official Production Release

### Consolidated & Added
- **Unified Web & API Security Platform:** Integrated API-first assessment capabilities directly into TIRweb (`tirweb/core/`, `tirweb/discovery/`, `tirweb/api/`, `tirweb/protocols/`, `tirweb/engines/`, `tirweb/platform/`).
- **Centralized Version Identity:** Established `VERSION` (`1.0.0`) and `tirweb.__version__` (`1.0.0`, `Production`), surfaced via `tirweb version`, `tirweb --version`, reports, SARIF, and `/api/health`.
- **API Specification Ingestion & Inventory:** Added OpenAPI 2.0/3.0/3.1, GraphQL introspection/SDL, `.proto`, `.har`, and JS route discovery (`tirweb discover`).
- **API & Protocol Security Modules:** Added multi-role BOLA/BFLA/BOPLA, deep JWT/OAuth2/OIDC checks, GraphQL depth/alias/batching/authz, gRPC h2c/reflection/RPC authz, RFC 6455 WebSocket CSWSH/TLS/message/burst checks, schema-aware fuzzing, and controlled OOB SSRF verification.
- **Business Logic Workflow Engine:** Added declarative YAML workflow testing (`rules/workflows/*.yaml`) across 7 industry sectors.
- **Platform Persistence & Governance:** Added SQLite database (`tirweb db` backup/restore/stats), finding deduplication & analyst triage (`tirweb triage`), Attack Surface Management (`tirweb asm`), API diff & multi-environment comparison (`tirweb diff`), regression retest (`tirweb regression`), scheduled scans with production guardrails (`tirweb schedule`), Mode 4 manual repeater (`tirweb manual-test`), RBAC Web UI & Posture Dashboard (`tirweb serve`, `tirweb dashboard`, `tirweb user`), and `tirweb init-config` / saved profiles.
- **Hardened Security & Consolidation:** Enforced API body-size limits, `rules/` checklist path allowlisting, security HTTP headers on Web UI/API, cleaned `Dockerfile`, moved legacy artifacts to `archive/`, and delivered the complete Version 1.0.0 End-User Operational Manual.
