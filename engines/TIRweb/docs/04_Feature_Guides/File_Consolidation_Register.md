# TIRweb Version 1.0.0 — File-Level Review & Consolidation Register (§4)

**Product:** TIRweb (`Version 1.0.0 — Production`)  
**Review Objective:** Align all Web, API (integrated TIRapi), Protocol, Platform DB, CI/CD, and Script files under one authoritative codebase while preserving 100% of implemented capabilities and archiving obsolete pre-release files cleanly.

---

## 1. Repository Consolidation Architecture Decisions

- **Authoritative Source Package:** `tirweb/` (structured into `core/`, `discovery/`, `api/`, `protocols/`, `engines/`, `platform/`, `templates/`) remains the unified package referenced by `pyproject.toml`, `Dockerfile`, and `tests/`. Renaming to `src/` was explicitly avoided per instruction §6 ("Adapt the structure according to the actual technology and architecture") to avoid breaking editable installs, golden tests, and CI workflows.
- **Centralized Release Identity:** Introduced `VERSION` (`1.0.0`), centralized `APP_NAME`, `__version__`, and `RELEASE_TYPE` inside `tirweb/__init__.py`, and propagated them automatically to `tirweb/cli.py`, `tirweb/reporter.py`, `tirweb/exporters.py`, `tirweb/platform/web_ui.py`, and HTML/PDF templates.
- **Legacy Files Archived:** Historical HTML drafts (`report_v2.html`), design notes (`tirweb.txt`), and outdated pre-consolidation documentation (`tirweb_documentation.md`) were moved to `archive/` so no outdated pre-v1.0.0 files sit in the root operational path.
- **Deployment & Script Consolidation:** Moved scattered CI/CD YAML/Jenkins templates from `integrations/cicd/` into `deployment/cicd/` and organized root maintenance script `convert_wstg_excel.py` into `scripts/maintenance/convert_wstg_excel.py`, alongside new `scripts/installation/`, `scripts/database/`, and `scripts/verification/`.

---

## 2. File Consolidation Register

| Existing / Tracked File | Functionality | Proposed Action | Final Location | Validation |
|---|---|---|---|---|
| `VERSION` | Authoritative plain-text release string (`1.0.0`) | Retain (New) | `VERSION` | Pass |
| `LICENSE` | Official Apache-2.0 production license | Retain (New) | `LICENSE` | Pass |
| `CHANGELOG.md` | Release version history through v1.0.0 | Retain (New) | `CHANGELOG.md` | Pass |
| `pyproject.toml` | PEP 621 package metadata, v1.0.0 declaration, ruff/mypy config | Refactor | `pyproject.toml` | Pass |
| `requirements.txt` | Locked dependency specifications | Retain | `requirements.txt` | Pass |
| `Dockerfile` | Multi-stage OCI container with WeasyPrint, `nuclei`, `trivy`, `testssl.sh` (removed duplicate stage) | Refactor | `Dockerfile` | Pass |
| `.dockerignore` | Container build context exclusions | Retain | `.dockerignore` | Pass |
| `.gitignore` | Git ignore rules for venv, caches, local `.db`, temp outputs | Retain | `.gitignore` | Pass |
| `.github/workflows/ci.yml` | GitHub Actions lint, mypy, YAML validation, pytest, benchmark | Refactor | `.github/workflows/ci.yml` | Pass |
| `README.md` | Primary repository overview & v1.0.0 entry guide | Refactor | `README.md` | Pass |
| `tirweb/__init__.py` | Centralized `APP_NAME`, `__version__="1.0.0"`, `RELEASE_TYPE="Production"` | Refactor | `tirweb/__init__.py` | Pass |
| `tirweb/cli.py` | Unified Typer CLI (`scan`, `discover`, `report`, `doctor`, `validate`, `triage`, `asm`, `diff`, `regression`, `schedule`, `dashboard`, `serve`, `manual-test`, `user`, `db`, `init-config`, `profile`, `version`) | Refactor | `tirweb/cli.py` | Pass |
| `tirweb/models.py` | Pydantic models, checklist schema, `ProbeFinding`, `AuthContext`, `ApiInventory` | Refactor | `tirweb/models.py` | Pass |
| `tirweb/orchestrator.py` | Unified Web + API + Protocol + Workflow assessment pipeline | Retain | `tirweb/orchestrator.py` | Pass |
| `tirweb/probes.py` | 24+ native async HTTPx web & security probes + `ScanContext` scope/budget guard | Retain | `tirweb/probes.py` | Pass |
| `tirweb/dispatcher.py` | Tool dispatcher (`nuclei`, `trivy`, `testssl.sh`) with timeout/redaction | Retain | `tirweb/dispatcher.py` | Pass |
| `tirweb/reporter.py` | HTML/PDF compliance matrix generator + Evidence & Global matrices | Refactor | `tirweb/reporter.py` | Pass |
| `tirweb/exporters.py` | JSON, SARIF 2.1.0, and flat CSV exporters (dynamic driver version) | Refactor | `tirweb/exporters.py` | Pass |
| `tirweb/templates/audit_report.html` | Jinja2 executive report template (v1.0.0 metadata, extended sections, golden compatibility) | Refactor | `tirweb/templates/audit_report.html` | Pass |
| `tirweb/templates/dashboard.html` | Interactive HTML Posture Dashboard & Guided Assessment generator | Refactor | `tirweb/templates/dashboard.html` | Pass |
| `tirweb/core/identities.py` | Multi-role identity pool & automated OAuth2/JWT token acquisition & refresh | Retain | `tirweb/core/identities.py` | Pass |
| `tirweb/core/redaction.py` | Automatic secret/token/PII masking in HTTP logs & evidence | Retain | `tirweb/core/redaction.py` | Pass |
| `tirweb/core/safety.py` | Environment tier guardrails, production downgrade protection, emergency stop, JSONL audit trail | Retain | `tirweb/core/safety.py` | Pass |
| `tirweb/core/evidence.py` | Deterministic `curl`/masked request/response reproduction artifacts | Retain | `tirweb/core/evidence.py` | Pass |
| `tirweb/discovery/openapi.py` | OpenAPI v3 / Swagger v2 spec ingestion, schema checks & fuzz seeds | Retain | `tirweb/discovery/openapi.py` | Pass |
| `tirweb/discovery/graphql_schema.py` | GraphQL SDL/introspection parser & sensitive field analysis | Retain | `tirweb/discovery/graphql_schema.py` | Pass |
| `tirweb/discovery/proto.py` | gRPC `.proto` contract parser & streaming/auth metadata extractor | Retain | `tirweb/discovery/proto.py` | Pass |
| `tirweb/discovery/traffic.py` | HAR capture & JS route discovery consolidated into `ApiInventory` | Retain | `tirweb/discovery/traffic.py` | Pass |
| `tirweb/api/authz.py` | Multi-identity BOLA/IDOR, BFLA, Tenant isolation & BOPLA/Mass-Assignment probes | Retain | `tirweb/api/authz.py` | Pass |
| `tirweb/api/jwt_oauth.py` | JWT/JWK `alg:none`, symmetric brute/weakness & OIDC checks | Retain | `tirweb/api/jwt_oauth.py` | Pass |
| `tirweb/api/graphql.py` | GraphQL introspection, depth limit, batching/aliases & op authz checks | Retain | `tirweb/api/graphql.py` | Pass |
| `tirweb/api/ratelimit_data.py` | Rate-limiting, header telemetry & PII/sensitive response exposure checks | Retain | `tirweb/api/ratelimit_data.py` | Pass |
| `tirweb/api/fuzzer.py` | Schema-guided payload fuzzer (SQLi/XSS/CRLF/Content-Type confusion/boundary checks) | Retain | `tirweb/api/fuzzer.py` | Pass |
| `tirweb/protocols/grpc.py` | HTTP/2 cleartext/TLS reflection, metadata auth & protobuf fuzzing | Retain | `tirweb/protocols/grpc.py` | Pass |
| `tirweb/protocols/websocket.py` | RFC 6455 handshake, CSWSH origin test, unauth frames & burst/oversize fuzzing | Retain | `tirweb/protocols/websocket.py` | Pass |
| `tirweb/engines/workflow.py` | Multi-step business-logic workflow runner (skip-step, replay, stale state) | Retain | `tirweb/engines/workflow.py` | Pass |
| `tirweb/engines/ssrf.py` | Controlled OOB SSRF canary correlation (`--ssrf-callback-url`) | Retain | `tirweb/engines/ssrf.py` | Pass |
| `tirweb/platform/db.py` | SQLite ORM/persistence, dedup UIDs, RBAC users, `backup_to`, `restore_from`, `get_stats` | Refactor | `tirweb/platform/db.py` | Pass |
| `tirweb/platform/triage.py` | Finding lifecycle transitions (`OPEN` -> `CONFIRMED`/`FALSE_POSITIVE`/`RISK_ACCEPTED`/`FIXED`/`REOPENED`) | Retain | `tirweb/platform/triage.py` | Pass |
| `tirweb/platform/asm.py` | API Attack Surface Management ownership & exposure aggregation | Retain | `tirweb/platform/asm.py` | Pass |
| `tirweb/platform/diff.py` | Schema/inventory drift & cross-environment posture delta comparison | Retain | `tirweb/platform/diff.py` | Pass |
| `tirweb/platform/regression.py` | Deterministic retest engine for verifying prior findings | Retain | `tirweb/platform/regression.py` | Pass |
| `tirweb/platform/scheduler.py` | Maintenance-window recurring scan scheduler & webhook notifications | Retain | `tirweb/platform/scheduler.py` | Pass |
| `tirweb/platform/manual_assist.py` | Mode 4 single-endpoint manual HTTP runner & masked repro exporter | Retain | `tirweb/platform/manual_assist.py` | Pass |
| `tirweb/platform/web_ui.py` | Asyncio HTTP RBAC platform server (hardened with 10 MiB cap, path-traversal guard, security headers) | Refactor | `tirweb/platform/web_ui.py` | Pass |
| `rules/tirweb_checklist_v1.yaml` | Core 42-check hybrid baseline checklist | Retain | `rules/tirweb_checklist_v1.yaml` | Pass |
| `rules/tirweb_wstg_v42_full.yaml` | Full 99-check OWASP WSTG v4.2 Web checklist | Retain | `rules/tirweb_wstg_v42_full.yaml` | Pass |
| `rules/tirweb_api_v1.yaml` | Unified 14-check OWASP API Top 10 2023 + DPDP Rules 2025 checklist | Retain | `rules/tirweb_api_v1.yaml` | Pass |
| `rules/workflows/*.yaml` (7 files) | Industry business-logic templates (Banking, E-commerce, Edu, Govt, Health, Insurance, SaaS) | Retain | `rules/workflows/*.yaml` | Pass |
| `benchmarks/*` | Ground-truth accuracy evaluation scripts & compose stack | Retain | `benchmarks/*` | Pass |
| `integrations/cicd/*` | Legacy CI/CD folder location | Refactor / Move | `deployment/cicd/*` | Pass |
| `convert_wstg_excel.py` | WSTG checklist conversion helper script | Refactor / Move | `scripts/maintenance/convert_wstg_excel.py` | Pass |
| `scripts/installation/*` | Windows (`install_windows.ps1`) & Linux (`install_linux.sh`) setup scripts | Retain (New) | `scripts/installation/*` | Pass |
| `scripts/database/backup_restore.py` | Standalone verified SQLite backup/restore/stats operator utility | Retain (New) | `scripts/database/backup_restore.py` | Pass |
| `scripts/verification/verify_release.py` | Static self-security audit, lint, mypy, YAML validation & SHA-256 generator | Retain (New) | `scripts/verification/verify_release.py` | Pass |
| `samples/*` | OpenAPI, GraphQL, Proto, Auth, Identities, HAR inputs + verified `outputs/` | Retain (New) | `samples/*` | Pass |
| `tests/*.py` (13 test suites + fixtures) | Unit, Integration, Protocol, Platform, Golden Regression & v1.0.0 Release tests | Retain | `tests/*.py` | Pass |
| `tirweb_schema.json` | Published JSON schema definition for checklist YAML | Retain | `tirweb_schema.json` | Pass |
| `tirweb_report.html` | Historical pre-v1.0.0 root sample HTML report (preserved for traceability) | Retain | `tirweb_report.html` | Pass |
| `report_v2.html` | Legacy early prototype HTML report | Archive | `archive/report_v2.html` | Pass |
| `tirweb.txt` | Early raw requirements/scratch notes | Archive | `archive/tirweb.txt` | Pass |
| `tirweb_documentation.md` | Superseded pre-v1.0.0 architecture design doc | Archive | `archive/tirweb_documentation.md` | Pass |
