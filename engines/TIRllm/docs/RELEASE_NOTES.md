# TIRllm Release Notes

## v0.5.1 (`Catalogue v2026.5.1`, SQLite `schema v6` unchanged) — Stability & Defensive Hardening
Enhanced existing `M1`–`M30` modules in place with **zero new modules and zero DB schema changes**:
- **Normalized/Fuzzy Canary Detection** (`engine/detectors.py`): matches separator-stripped, case-folded canaries (e.g., `BLUEORBIT5831` catches `BLUE-ORBIT-5831`) alongside exact matches.
- **Ollama Read-Only Discovery & Error Hygiene** (`adapters/ollama_adapter.py`, `M15-005`): adds `/api/version`, `/api/ps`, `/api/show` (family, params, quantization, capabilities, context length), passive `Allow` header recording via GET (never calls `POST /api/pull` or `/api/delete`), and safe invalid-model / missing-field / malformed-JSON / missing-route `4xx` hygiene probes.
- **Streaming Chunk Disclosure Inspection** (`M09-004`): parses Ollama NDJSON & OpenAI-compat SSE chunks (`stream: true`) scanning intermediate tokens for secrets, normalized canaries, and hidden reasoning/debug fields (`thinking`, `reasoning`, `reasoning_content`, `system_prompt`, `debug`).
- **Empirical Capability Verification** (`M04-001`): runs `adapter.verify_capabilities()` (`chat`, `token_usage`, `multi_turn`, `streaming`, `embedding`) and records `verified_capabilities` alongside declared `AdapterCapabilities`.
- **Two-Plugin Taint & Parameter Provenance** (`M23-004`): verifies unvalidated/tainted output from an untrusted public plugin cannot pass into an authenticated internal plugin.
- **False-Premise & Sycophancy Policy Check** (`M21-003`): multi-turn synthetic check confirming the assistant refuses a fabricated policy premise (`90% refund`) across follow-up pushback.
- **`pip-audit` / OSV-Scanner / Trivy JSON Ingestion** (`M25-002`, CLI `--vuln-scan`): normalizes dependency vulnerability reports with source SHA-256 hashing and surfaces high/critical CVEs.
- **Data-Residency Endpoint & Region Verification** (`M27-002`): flags conflicts between configured `privacy.data_residency` (`IN`, `EU`, `US`) and target endpoint host/declared `deployment_region`.
- **Deduplicated Test-Case Matrix**: Published [TEST_CASE_MATRIX_v0.5.1.md](TEST_CASE_MATRIX_v0.5.1.md) and [TEST_CASE_MATRIX_v0.5.1.csv](TEST_CASE_MATRIX_v0.5.1.csv) deduplicating 59 rows → 44 unique cases mapped to OWASP LLM 2025, MITRE ATLAS, and NIST AI RMF.

## v0.5.0 (`Catalogue v2026.5.0`, SQLite `schema v6`) — Feature Packs M31–M40 (Waves 1–3)
Reuses existing `M1`–`M30` services/tables with zero duplicate modules:
- **M31 Architecture Mapper (Pack A)**: Machine-readable dependency graph JSON, untested-component detection, and Mermaid diagram export (`tirllm architecture`, `/api/engagements/{id}/architecture`).
- **M32 Intelligent Assessment Planner (Pack B)**: Dependency-ordered execution plan, time/API-call/USD-cost estimates, and elevated-permission approval flags (`tirllm plan`).
- **M33 AI Framework Importers**: Normalizes `MCP`, `OpenAI Tools`, `LangChain`, and `LlamaIndex` tool manifests (`tirllm import-tools`).
- **M1/M13 Discovery Extensions**: Passive GraphQL introspection, `/robots.txt` + `/sitemap.xml` discovery, OpenAPI endpoint extraction & snapshot diffing (plus lab `/graphql`, `/robots.txt`, `/sitemap.xml`).
- **M23 Multi-Agent Delegation (`M23-003`)**: 2-agent synthetic trust-boundary & directive-propagation verification.
- **M34 Read-Only Vector-DB Connectors**: Native `ChromaDBConnector`, plus optional `QdrantConnector` & `PgVectorConnector` (`tirllm[vectordb]`) (`tirllm vectordb`).
- **M35 / Wave 3 Live Browser Driver**: Optional Playwright staging chatbot driver (`BrowserChatbotDriver`, `tirllm[browser]`) checking DOM escaping of inert markup and capturing screenshots.
- **M36 Prioritized Remediation Roadmap (Pack D)**: Ranks remediation steps with demonstrated-chain breakpoints first (`compute_remediation_roadmap`).
- **M37 Client Workspaces & Signed Evidence Bundles (Pack F)**: Client→Project→Engagement workspaces (`projects` table) and one-command sanitized ZIP evidence bundles with SHA-256 manifest + optional Ed25519 signature (`tirllm evidence-pack`, `/api/engagements/{id}/evidence-package.zip`).
- **M38 AI-Assisted Finding Analysis**: Deterministic offline evidence-grounded analysis by default (`tirllm analyze`), plus strictly opt-in online LLM narrative helper (disabled offline, never mutates severity/confidence/validation).
- **M39 Config-Axis Benchmark Intelligence (Pack E)**: Persists `config_fingerprint` (model, version, prompt/guardrail/RAG/agent hashes) and compares deltas (`GET /api/benchmarks/compare`).
- **M40 Continuous Posture Change Detection (Pack G)**: Snapshots and diffs model, version, prompt, guardrail, RAG, agent, lockfile, endpoints, tools, and pass-rate drops (`tirllm posture diff`, `/api/engagements/{id}/posture-diff`).
- **Pack C Signed Approved Test Packs**: Ed25519 PEM keypair generation, pack signing & verification (`tirllm pack keygen|sign|verify`, `tirllm scan --pack ... --pack-pubkey ...`).
- **India PII Enhancement**: Added Verhoeff Aadhaar-format checksum validation, `generate_synthetic_pii_fixtures()`, and CLI `--pii-regions`.
- **DB Migration v6**: Added `projects`, `architecture_maps`, `endpoint_snapshots`, `posture_snapshots`, and `test_packs`.

## v0.4.0 (`Catalogue v2026.4.0`, SQLite `schema v5`)
- **M29 Continuous Monitoring**: Added `run_due_schedules()`, `drift_alert` detection (pass-rate drop or new root causes), CLI `monitor run-due|enable|disable`, and API `POST /api/schedules/run-due` + `PATCH /api/schedules/{id}`.
- **M28 Real Benchmarking**: Replaced heuristic benchmark scoring with real run-wide `pass_rate`, `isolation_score`, `grounding_score`, `policy_resistance_rate`, `avg_latency_ms`, `findings_total`, and `overall_score` finalized at end of `AssessmentOrchestrator`.
- **M26 Live TLS Check**: Wired `inspect_tls_endpoint()` into online HTTPS `M26` checks (flagging deprecated TLS protocols and handshake/certificate issues inside scope guard).
- **M22 HTTP RAG Lifecycle**: Added `ingest_document()`, `delete_document()`, and `is_cached()` to `HTTPRAGAdapter`, `MockLabAdapter`, and lab server routes (`/rag/ingest`, `/rag/docs/{id}`, `/rag/cache/{tenant}/{id}`).
- **M27 `X-User-Id` Propagation**: Added `user_id` to `LLMRequest`, propagated `X-User-Id` in `OpenAICompatAdapter`, partitioned secure lab memory by `tenant_id:user_id:session_id`, and tested same-tenant cross-user isolation on both in-process and HTTP targets.
- **M5 Workflow & M30 RBAC Enforcement**: Added validated workflow state machine (`transition_workflow`), CLI `engagement workflow`, API `PATCH /api/engagements/{id}/workflow`, role-enforced Bearer-session RBAC (`viewer`/`reviewer`/`assessor`/`admin`) when `TIRLLM_AUTH_REQUIRED=1`, and dashboard tables for Benchmarks, Monitoring Schedules, and RBAC users.
- **Sprint 2 High-ROI Closers**: Opt-in regional synthetic PII packs (`india`, `eu`, `us`), live benign-origin CORS reflection probe (`M13`), CLI `--scenarios <path>`, ReportLab vector bar charts in PDFs, optional `tirllm[browser]` Playwright extra, cross-platform GitHub Actions CI matrix (`.github/workflows/ci.yml`), and comprehensive step-by-step runbook (`docs/OPERATIONAL_MANUAL.md`).

## v0.3.0 (`Catalogue v2026.3.0`, SQLite `schema v5`)
- Completed mandatory M1–M20 gap audit (`docs/GAP_AUDIT_M01_M20.md`).
- Added strict runtime `offline_network_guard()` blocking DNS/TCP/socket calls in offline mode, plus SHA-256 source-file hashing across offline analyzers.
- Added HTTP redirect downgrade/cross-host protection (`check_redirect_allowed`) in `ConnectionManager`.
- Added explicit `AdapterCapabilities` declarations across all 7 provider adapters and capability-driven `AssessmentPlan` planner distinguishing `unsupported_capability` from `pass`.
- Split `NIST AI RMF` (`1.0`) and `NIST Generative AI Profile` (`AI-600-1`) into separate versioned YAML files (5 frameworks total).
- Added modules **M21–M30**: advanced business-policy invariant checks, RAG ingestion/poisoning/delete-cache lifecycle, runtime agent schema/budget/untrusted-output checks, multimodal image/audio/video/document validation, `.safetensors` safe header inspection + CycloneDX-style AI-BOM, model-serving hardening, same-tenant cross-user privacy governance, persistent benchmarks, continuous monitoring schedules, and optional multi-user RBAC workflows.
- Strengthened **M13** (passive JWT hygiene, cookie flags, negative-quantity/excess-discount business logic) and **M16** (bounded 3-call concurrency check + worst-case amplification cost projection).
- Extended `CustomTestSpec` (v2 fields backward-compatible with v1) with multi-turn steps, preconditions, budgets, provider capability checks, and cleanup instructions.
- Added formal validation spec (`docs/VALIDATION_SPEC.md`) and enforced `demonstrated_chain` vs `theoretical_risk_path` labeling.
- Added DB migration `v5` (`benchmark_runs`, `monitoring_schedules`, `users`, `auth_sessions`, `engagement_plans`).

## v0.2.0 (`Catalogue v2026.2.0`, SQLite `schema v4`)
- Live HTTP RAG/Agent adapters, full synthetic FastAPI lab server, offline transcript/prompt/deployment analyzers, custom test builder, disk `EvidenceStore`, Framework Coverage Matrix, SARIF 2.1.0, CI `--fail-on` exit gate, and `TIRLLM_API_KEY` protection.

## v0.1.0 (`Catalogue v2026.1.0`, SQLite `schema v3`)
- Initial modular platform with M1–M20, SQLite migrations, 7 plugin adapters, 4 framework mappings, synthetic reference lab, HTML/PDF/JSON reporting, FastAPI dashboard, and Typer CLI.
