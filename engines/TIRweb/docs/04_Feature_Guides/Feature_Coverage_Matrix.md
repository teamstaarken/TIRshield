# TIRweb Version 1.0.0 — Master Feature Coverage & Traceability Matrix (§12)

**Product:** TIRweb (`Version 1.0.0 — Production`)  
**Standard Classifications Used:**
1. **Implemented and verified** — Executed & validated with passing tests and live CLI verification.
2. **Implemented but requires correction** — Present in codebase, defects noted for follow-up.
3. **Partially implemented** — Core capability operational with explicit documented scope boundaries/external dependencies.
4. **Planned but not implemented** — Future roadmap item documented as a known limitation.
5. **Deprecated or archived** — Preserved under `archive/` outside production execution paths.

---

| ID | Feature Name | Origin Phase | Consolidated Source File(s) | Dependencies | Impl. Status | Integ. Status | Unit Tests | Integ. Tests | Regress. Tests | Security Tests | Production Classification |
|---|---|---|---|---|---|---|---|---|---|---|---|
| **F-01** | Core CLI (`scan`, `validate`, `doctor`, `version`, `init-config`, `profile`) | Phase 0 / v1.0 | `tirweb/cli.py`, `tirweb/__init__.py` | `typer`, `rich` | Complete | Complete | Pass | Pass | Pass | Pass | **1. Implemented and verified** |
| **F-02** | Checklist Validation & Compliance Matrix Engine (DPDP, CERT-In, RBI, OWASP WSTG & API Top 10) | Phase 0 / 1 | `tirweb/models.py`, `tirweb/reporter.py`, `rules/*.yaml` | `pydantic`, `pyyaml` | Complete | Complete | Pass | Pass | Pass | Pass | **1. Implemented and verified** |
| **F-03** | Web Application Assessment (24+ HTTPx Probes + WSTG v4.2) | Phase 0 | `tirweb/probes.py`, `rules/tirweb_wstg_v42_full.yaml` | `httpx`, `cryptography` | Complete | Complete | Pass | Pass | Pass | Pass | **1. Implemented and verified** |
| **F-04** | API Discovery (OpenAPI v3, Swagger v2, GraphQL SDL, Protobuf `.proto`, HAR, JS Routes) | Phase 1 | `tirweb/discovery/*.py` | `pyyaml`, `httpx` | Complete | Complete | Pass | Pass | Pass | Pass | **1. Implemented and verified** |
| **F-05** | Multi-Identity Auth, OAuth2 Client-Creds & Secret Redaction | Phase 1 / 4 | `tirweb/core/identities.py`, `tirweb/core/redaction.py` | `httpx`, `pyyaml` | Complete | Complete | Pass | Pass | Pass | Pass | **1. Implemented and verified** |
| **F-06** | REST Authz Engine (BOLA/IDOR, BFLA, Tenant Isolation, BOPLA/Mass-Assignment) | Phase 1 | `tirweb/api/authz.py` | `httpx` | Complete | Complete | Pass | Pass | Pass | Pass | **1. Implemented and verified** |
| **F-07** | JWT / JWK / OIDC Security Engine (`alg:none`, symmetric/weakness, claims, PII) | Phase 1 | `tirweb/api/jwt_oauth.py` | `pyjwt`, `httpx` | Complete | Complete | Pass | Pass | Pass | Pass | **1. Implemented and verified** |
| **F-08** | GraphQL Security Engine (Introspection, Depth Limit, Batch/Alias, Op Authz) | Phase 1 | `tirweb/api/graphql.py`, `tirweb/discovery/graphql_schema.py` | `httpx` | Complete | Complete | Pass | Pass | Pass | Pass | **1. Implemented and verified** |
| **F-09** | Rate Limiting & Sensitive PII/PCI Response Exposure Engine | Phase 1 | `tirweb/api/ratelimit_data.py` | `httpx` | Complete | Complete | Pass | Pass | Pass | Pass | **1. Implemented and verified** |
| **F-10** | Controlled API Fuzzing (SQLi/XSS/CRLF/Content-Type Confusion/Boundary) | Phase 1 / 4 | `tirweb/api/fuzzer.py` | `httpx` | Complete | Complete | Pass | Pass | Pass | Pass | **1. Implemented and verified** |
| **F-11** | gRPC Security Module (HTTP/2 reflection, metadata auth, `.proto` contracts) | Phase 2 | `tirweb/protocols/grpc.py`, `tirweb/discovery/proto.py` | `httpx[http2]` | Complete* | Complete | Pass | Pass | Pass | Pass | **3. Partially implemented** *(HTTP/2 reflection & frame probing complete; native `grpcio` binary TLS stub optional)* |
| **F-12** | WebSocket Security Module (Handshake, CSWSH Origin, Unauth frames, Burst/Oversize) | Phase 2 / 4 | `tirweb/protocols/websocket.py` | `websockets` / HTTPx | Complete | Complete | Pass | Pass | Pass | Pass | **1. Implemented and verified** |
| **F-13** | Stateful Business Logic Workflow Engine (7 Industry YAML Templates) | Phase 2 / 4 | `tirweb/engines/workflow.py`, `rules/workflows/*.yaml` | `httpx`, `pyyaml` | Complete | Complete | Pass | Pass | Pass | Pass | **1. Implemented and verified** |
| **F-14** | Controlled OOB SSRF Canary Engine & Production Safety Guardrails | Phase 2 | `tirweb/engines/ssrf.py`, `tirweb/core/safety.py` | `httpx` | Complete | Complete | Pass | Pass | Pass | Pass | **1. Implemented and verified** |
| **F-15** | Persistent SQLite DB, Finding Deduplication, Triage & Backup/Restore (`tirweb db`) | Phase 3 / v1.0 | `tirweb/platform/db.py`, `tirweb/platform/triage.py`, `scripts/database/backup_restore.py` | `sqlite3` (stdlib) | Complete | Complete | Pass | Pass | Pass | Pass | **1. Implemented and verified** |
| **F-16** | Attack Surface Management (ASM), Multi-Env Diff & Deterministic Regression Retest | Phase 3 | `tirweb/platform/asm.py`, `diff.py`, `regression.py` | `sqlite3`, `httpx` | Complete | Complete | Pass | Pass | Pass | Pass | **1. Implemented and verified** |
| **F-17** | Posture Dashboard, RBAC Web UI & Guided Assessment Workflow (`serve`, `dashboard`) | Phase 3 / v1.0 | `tirweb/platform/web_ui.py`, `tirweb/templates/dashboard.html` | `asyncio` (stdlib), `jinja2` | Complete | Complete | Pass | Pass | Pass | Pass | **1. Implemented and verified** |
| **F-18** | Multi-Format Reporting & Evidence Bundles (HTML, WeasyPrint PDF, JSON, SARIF, CSV) | Phase 0–4 | `tirweb/reporter.py`, `tirweb/exporters.py`, `tirweb/core/evidence.py` | `jinja2`, `weasyprint` | Complete | Complete | Pass | Pass | Pass | Pass | **1. Implemented and verified** |
| **F-19** | External Tool Integration (`nuclei`, `trivy`, `testssl.sh`) & Docker All-In-One Image | Phase 0 / 1 | `tirweb/dispatcher.py`, `Dockerfile`, `deployment/cicd/*` | External OS CLIs / Docker | Complete | Complete | Pass (Mock) | Pass | Pass | Pass | **1. Implemented and verified** |
| **F-20** | Built-In Standalone MITM Proxy Server Daemon | Roadmap | — | — | None | N/A | N/A | N/A | N/A | N/A | **4. Planned but not implemented** *(Supports external HTTP/SOCKS `--proxy` forwarding & HAR import)* |
| **F-21** | Headless Browser SPA DOM Crawler | Roadmap | — | — | None | N/A | N/A | N/A | N/A | N/A | **4. Planned but not implemented** *(Uses HTTPx discovery + JS route extraction + OpenAPI/HAR)* |
| **F-22** | PostgreSQL Multi-Node Database Adapter | Roadmap | — | — | None | N/A | N/A | N/A | N/A | N/A | **4. Planned but not implemented** *(SQLite 3 single-file enterprise persistence verified in v1.0.0)* |
| **F-23** | Legacy Pre-v1.0 Drafts (`report_v2.html`, `tirweb.txt`, `tirweb_documentation.md`) | Pre-v1.0 | `archive/*` | None | Archived | N/A | N/A | N/A | N/A | N/A | **5. Deprecated or archived** |
