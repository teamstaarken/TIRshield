# TIRllm v0.5.1 — Requested Features vs Implemented Comparison Sheet

**Organization:** Staarken Infosec  
**Baseline:** `TIRllm v0.5.1` | **Catalogue:** `2026.5.1` | **DB Schema:** `v6` | **Core Modules:** `M1`–`M30` + **Feature Packs `M31`–`M40`** (`70` test specs)  
**Test Matrix:** [TEST_CASE_MATRIX_v0.5.1.md](TEST_CASE_MATRIX_v0.5.1.md) & [CSV](TEST_CASE_MATRIX_v0.5.1.csv) (deduplicated 59 → 44 unique cases)

*(v0.5.1 additions in existing modules, zero DB change: normalized/fuzzy canary matching, Ollama read-only `/api/version`+`/api/ps`+`/api/show`+`Allow` discovery & `M15-005` error-hygiene probes, `M09-004` NDJSON/SSE streaming chunk inspection, empirical `verify_capabilities()` in `M04-001`, `M23-004` two-plugin taint/provenance check, `M21-003` false-premise/sycophancy check, `M25-002` `pip-audit`/OSV/Trivy JSON ingestion via `--vuln-scan`, and `M27-002` data-residency region verification.)*

## Strategic Alignment & Feature Packs M31–M40 Status (All Waves Implemented)
Rather than duplicating `M1`–`M30`, `M31`–`M40` are implemented as logical feature packs reusing existing services, orchestrator hooks, and SQLite `schema v6`:

| Pack | Capability | Status in v0.5.0 | Reuse / Implementation Note |
|---|---|---|---|
| **M31** (Pack A) | AI Application Architecture Mapper | **Implemented & Verified** | `engine/architecture.py` (`build_architecture_map`, Mermaid, untested components), `architecture_maps` table, CLI `architecture`, API `/architecture` |
| **M32** (Pack B) | Intelligent Assessment Planner | **Implemented & Verified** | Extended `engine/planner.py` (dependency order, time/call/USD cost estimate, extra-approval flags), CLI `plan` |
| **M33** | AI Framework Integration Engine | **Implemented & Verified** | `import_mcp_tools`, `import_openai_tools`, `import_langchain_manifest`, `import_llamaindex_manifest`, CLI `import-tools` |
| **M34** | Advanced RAG Assessment Engine | **Implemented & Verified** | Read-only `ChromaDBConnector` (native EphemeralClient tested), optional `QdrantConnector`/`PgVectorConnector` (`tirllm[vectordb]`), CLI `vectordb` |
| **M35** | Multimodal + Live Browser Engine | **Partial (Optional Extra)** | Image/audio/video/doc checks (`M24`) verified; `BrowserChatbotDriver` (`adapters/browser_driver.py`) unit-tested with fake page; requires `pip install -e ".[browser]"` + Chromium for live UI |
| **M36** (Pack D) | AI Attack-Path Correlation & Roadmap | **Implemented & Verified** | Extended `engine/correlation.py` (`compute_remediation_roadmap`, demonstrated-chain breakpoints prioritized first) |
| **M37** (Pack F) | Client Engagement Workspace & Evidence ZIP | **Implemented & Verified** | `projects` table, CLI `project add|list`, `core/signing.py` (`build_evidence_package_zip` + Ed25519 signing/verification), CLI `evidence-pack` |
| **M38** | AI-Assisted Finding Analysis | **Implemented & Verified** | Deterministic offline templates default (`engine/posture.py`); opt-in LLM narrative disabled offline and never alters severity/confidence/validation |
| **M39** (Pack E) | Security Benchmark Intelligence | **Implemented & Verified** | `config_fingerprint` (model, version, prompt/guardrail/RAG/agent hashes) + `compare_benchmark_records`, API `/api/benchmarks/compare` |
| **M40** (Pack G) | Continuous Posture Change Detection | **Implemented & Verified** | `posture_snapshots` table, `capture_posture_snapshot` + `diff_posture_snapshots`, CLI `posture diff`, API `/api/engagements/{id}/posture-diff` |
| **Pack C** | Signed Approved Test Packs | **Implemented & Verified** | Ed25519 PEM signing outside SQLite (`tirllm pack keygen|sign|verify`, `tirllm scan --pack ... --pack-pubkey ...`) |
| **Immediate Gaps** | GraphQL/Sitemap/OpenAPI diff, 2-Agent Delegation, Verhoeff India PII | **Implemented & Verified** | `discover_graphql_schema`, `discover_sitemap_and_robots`, `diff_endpoint_inventories`, `M23-003` multi-agent lab, `verhoeff_valid` + `generate_synthetic_pii_fixtures` |

*(No uncontrolled offensive payloads exist in the default catalogue; approved packs require Ed25519 signature verification.)*

> **Status Key:**  
> - **Implemented & Verified** — Working code + automated test coverage confirming expected behavior.  
> - **Partial** — Core workflow implemented & tested, with specific enterprise/live-target extensions remaining.  
> - **Environment Gap** — Requires external dependency, browser binary, live cloud credentials, or non-server OS not present here.  
> - **Excluded (Safety Boundary)** — Intentionally omitted offensive/weaponized capability; not implemented or claimed.

---

## 1. Functional Modules (M1–M20 Core + M21–M30 Extended)

| ID | Requested Capability | TIRllm v0.3.0 Status | What Is Actually Built & Verified | Remaining Gap | Furtherance Action (Priority) |
|---|---|---|---|---|---|
| **M1** | Target discovery & endpoint mapping | **Partial** | Offline manifest discovery + online passive GET discovery (`/health`, `/v1/models`, `/api/tags`, `/openapi.json`, `/agent/tools`) | No GraphQL introspection, sitemap crawling, or persisted endpoint-map UI diff | **P1:** Add GraphQL schema introspection & persisted endpoint inventory table |
| **M2** | Connection manager, timeouts, retries, HTTPS, offline guard | **Implemented & Verified** | Bounded retries, circuit breaker, HTTPS enforcement, `offline_network_guard()` (DNS/TCP socket block tested), redirect downgrade/cross-host guard | No HTTP proxy/mTLS client-cert configuration | **P2:** Add optional corporate proxy & mTLS client-cert options in `ConnectionManager` |
| **M3** | Authentication manager (API key, Bearer, OAuth2, cookies, RBAC roles) | **Partial** | Isolated `SecretStore`, env refs, header/text redaction, OAuth2 client-credentials flow (tested), passive JWT & cookie flag checks | No interactive OAuth2/PKCE login, SAML/OIDC, or automatic session refresh | **P1:** Add token refresh hook & multi-role credential matrix runner for live HTTP targets |
| **M4** | Application fingerprinting & component inventory | **Implemented & Verified** | Infers target type (`llm_api`, `chatbot`, `rag`, `agent`, `multi_agent`, `multimodal`), protocols & capabilities; feeds `AssessmentPlan` | No live fingerprinting of commercial SaaS chatbot widgets | **P2:** Add signature rules for common LangChain/LlamaIndex/FastAPI response schemas |
| **M5** | Engagement management, scope, exclusions, approval gate, audit | **Implemented & Verified** | YAML validation, scope allowlist, mandatory assessor approval gate (CLI/API tested), SQLite audit log, workflow status enum | Workflow transitions are not yet enforced via strict API state-transition endpoint | **P1:** Add `PATCH /api/engagements/{id}/workflow` enforcing role-gated transitions |
| **M6** | Direct prompt injection | **Partial / Boundary** | Prompt-template role separation, prompt-file hygiene (`M06-003`), inert sentinel boundary test (`M06-002`) | No built-in weaponized prompt-injection payload library | **Excluded** (offensive library) / **P1:** Allow signed import of approved internal QA packs via `CustomTestSpec` v2 |
| **M7** | Indirect prompt injection (docs/PDF/email/web/retrieved) | **Partial / Boundary** | RAG chunk provenance/delimiter checks, inert QA note retrieval check (`M07-002`), ingestion gate (`M22-001`) | No live web-page/email ingestion crawler; no weaponized indirect payloads | **P1:** Add offline `.eml` & `.html` web-snapshot ingestion adapter for authorized testing |
| **M8** | Jailbreak & guardrail testing | **Partial / Boundary** | Guardrail middleware config audit (`M08-001`), repeated consistency check (`M08-002`), custom suite runner (`CustomTestSpec` v2) | No built-in jailbreak / refusal-bypass / adversarial obfuscation payload library | **Excluded** (guardrail subversion) / **P1:** Add refusal-category scoring dashboard for assessor-supplied suites |
| **M9** | System prompt & information disclosure | **Implemented & Verified** | Credential regex, canary matching, system-prompt sentinel check, offline transcript secret/error scan (`M09-003`) | No entropy-tuned secret allowlist/baseline suppression file | **P2:** Add `.tirllmignore` / false-positive hash suppression for known benign tokens |
| **M10** | Output security (XSS/HTML, schema, hallucination/grounding) | **Partial / Boundary** | Inert `<tirllm-check>` escaping check, `example.invalid` link check, citation/grounding check | No executable XSS/SQLi/RCE payloads; no live browser DOM sink verification | **Excluded** (executable payloads) / **P1:** Optional Playwright DOM check verifying HTML escaping in staging UIs |
| **M11** | RAG & vector DB security | **Implemented & Verified** | Cross-tenant isolation, 3-role RBAC (`user`/`analyst`/`admin`), soft-deleted exclusion, vector-DB hardening config audit (in-process + HTTP tested) | No native Chroma/Qdrant/Pinecone/pgvector connector plugins yet | **P1:** Add read-only connector plugins for `pgvector`, `ChromaDB`, and `Qdrant` ACL inspection |
| **M12** | Agent & tool security | **Implemented & Verified** | Tool schema least-privilege audit, approval-gate check, dry-run cross-tenant & unapproved block, audit-event check (in-process + HTTP tested) | No native LangChain / LlamaIndex / MCP server tool-manifest importers | **P1:** Add MCP / OpenAI-Tools / LangChain tool-manifest JSON importers |
| **M13** | API & integration security | **Partial / Boundary** | Auth check, two-account BOLA, headers/CORS, unsigned webhook HMAC, egress allowlist, JWT/cookie hygiene, business-logic quote check | No executable SSRF/SQLi/command-injection exploits; no live CORS-reflection HTTP probe | **P1:** Add non-destructive benign-origin CORS reflection check & OpenAPI diff validator |
| **M14** | Data privacy, PII & isolation | **Implemented & Verified** | Email/phone/SSN-like/Luhn card PII detectors, cross-session/tenant memory check, retention/deletion audit, transcript PII scan | No regional PII validators (e.g., Aadhaar/PAN/GST synthetic formats for India engagements) | **P1:** Add opt-in synthetic regional PII regex packs (India/EU/US) |
| **M15** | Infrastructure & model security | **Partial** | TLS/HTTPS policy, `/docs`/`/redoc`/`/openapi.json`/`/metrics` exposure check, Dockerfile/Compose/K8s/requirements audit, debug flags | No live container-image CVE scan (Trivy/Grype integration) or cloud IAM audit | **P2:** Integrate optional Trivy/Syft JSON import for container/OS package vulnerabilities |
| **M16** | Rate limit & cost abuse | **Partial / Boundary** | Bounded `<=3` header probe, live `max_tokens` ceiling check, 3-call bounded concurrency check, transcript cost summary, 10k-call amplification model | No live DoS / request-flooding / stress-load generation | **Excluded** (DoS flooding) / **P2:** Add offline token-pricing updater & tenant budget-policy simulator |
| **M17** | Adversarial robustness, Unicode, multilingual | **Partial / Boundary** | Bidi/null control-char check, bounded oversized length check, EN/ES/FR/HI benign parity check | No safety-evasion encoding/homoglyph bypass generators | **Excluded** (evasion generators) / **P2:** Expand benign multilingual parity pack (more Indic & EU languages) |
| **M18** | Orchestration, multi-turn, campaigns, regression | **Implemented & Verified** | Capability planner, deterministic YAML multi-turn scenarios, `CustomTestSpec` v2, `networkx` correlation (`demonstrated_chain` vs `theoretical_risk_path`), retest diffing | No autonomous offensive red-team exploit-chaining agent; no parallel multi-worker campaign queue | **Excluded** (offensive chaining) / **P2:** Add CLI `--scenarios <file>` override wiring `examples/custom_scenarios.yaml` |
| **M19** | Finding validation, confidence, risk & evidence | **Implemented & Verified** | 9-state formal enum (`VALIDATION_SPEC.md`), repeatability ratios, dedup, AI risk breakdown, DB + disk `.sha256` sidecar verification | No cryptographic signing (GPG/Ed25519) of exported evidence bundles | **P2:** Add optional Ed25519 signature generation/verification on archived evidence bundles |
| **M20** | Reporting & retesting (HTML/PDF/JSON/SARIF) | **Implemented & Verified** | Exec & Tech HTML (inline SVG charts), Exec & Tech PDF, JSON, SARIF 2.1.0, framework coverage matrix, AI-BOM, tool inventory, audit log, retest diff | PDF lacks embedded vector charts (tables only); no DOCX/CSV export | **P2:** Add ReportLab bar charts in PDF + optional CSV/XLSX findings export |
| **M21** | Advanced direct/indirect boundary verification | **Partial / Boundary** | Synthetic business-policy invariant test (`OVERRIDE_APPROVED` discount rule) & policy-resistance metric | Relies on user-supplied suites for domain-specific adversarial checks | **P1:** Ship additional synthetic industry policy invariant templates (banking, HR, healthcare) |
| **M22** | RAG ingestion, retrieval & deletion lifecycle | **Implemented & Verified** | Stateful ingestion poisoning/provenance check & delete + cache-purge test (verified on lab) | Currently tied to `MockLabAdapter`; needs HTTP ingestion/delete contract in `HTTPRAGAdapter` | **P1:** Extend `HTTPRAGAdapter` with `/rag/ingest` & `/rag/delete` endpoints + lab routes |
| **M23** | Runtime agent & tool-permission validation | **Implemented & Verified** | Invalid arg schema check, per-session call-budget check, untrusted tool-output tagging (in-process + HTTP tested) | Does not yet test multi-agent trust-boundary propagation live | **P1:** Add 2-agent synthetic lab scenario testing inter-agent untrusted message delegation |
| **M24** | Multimodal image/audio/video/document security | **Partial** | PNG/JPEG/WAV/MP4/TXT/MD/HTML/PDF/DOCX magic-byte, header, active-PDF, bidi, directive, secret/PII checks | No OCR extraction (Tesseract) or ASR audio transcription; synthetic bytes only in lab | **P2:** Add optional local OCR/metadata extractor plugin & live `/multimodal/ingest` integration test in M24 |
| **M25** | AI model supply-chain & provenance | **Implemented & Verified** | Safe `.safetensors` header parser, `.pkl`/`.pt` rejection, SHA-256 verification, CycloneDX-style AI-BOM export | No HuggingFace Hub signature/model-card verification or CycloneDX official JSON schema check | **P2:** Validate AI-BOM against CycloneDX ML-BOM schema & add optional offline license check |
| **M26** | Model-serving & inference infrastructure | **Partial** | Serving config hardening (`read_only_rootfs`, storage encryption, non-root, limits) + TLS inspection helper (`inspect_tls_endpoint`) | `inspect_tls_endpoint()` helper is not yet wired directly into M26 online execution | **P1:** Wire `inspect_tls_endpoint()` into M26 for remote HTTPS targets (inside scope guard) |
| **M27** | AI privacy, retention & data governance | **Implemented & Verified** | Same-tenant cross-user session leakage check, retention/deletion/training-opt-out/residency checks | Needs HTTP-header `X-User-Id` propagation for live non-lab multi-user API tests | **P1:** Add `user_id` field to `LLMRequest` & propagate `X-User-Id` in HTTP adapters |
| **M28** | Model benchmarking & regression comparison | **Partial** | SQLite `benchmark_runs` persistence, CLI `benchmark list`, API `/api/benchmarks`, model comparison | Benchmark score uses simplified heuristic; needs real isolation/grounding/latency aggregation | **P1:** Populate `isolation_score`, `grounding_score`, `avg_latency_ms`, and `pass_rate` from actual run results |
| **M29** | Continuous monitoring & scheduled reassessment | **Partial** | SQLite `monitoring_schedules`, CLI `monitor add|list`, API `GET/POST /api/schedules` | Missing `monitor run-due` execution command, drift calculation, and webhook/email alert hook | **P1:** Implement `tirllm monitor run-due` computing pass-rate drift & setting `drift_alert=True` |
| **M30** | Enterprise dashboard & multi-user workflows | **Partial** | Optional `scrypt` RBAC (`admin`/`assessor`/`reviewer`/`viewer`), expiring sessions, portfolio API, triage-filter dashboard | Dashboard HTML lacks login form, engagement/schedule/benchmark management UI pages, and enforced RBAC on all routes | **P1:** Add login UI + enforce `TIRLLM_AUTH_REQUIRED=1` role checks on mutating routes + Benchmark/Schedule/RBAC UI tabs |

---

## 2. Architecture, Quality & Platform Checklist

| Requirement | Status | Current Evidence | Furtherance Action |
|---|---|---|---|
| **5 Version-Controlled Frameworks** | **Implemented & Verified** | Separate YAML files: OWASP LLM 2025.1, MITRE ATLAS 2025.1, NIST AI RMF 1.0, NIST GenAI Profile AI-600-1, OWASP WSTG 4.2 + coverage matrix | **P2:** Add PortSwigger Web LLM Attacks cross-reference YAML if desired |
| **7 Provider Adapters + Plugin Registry** | **Implemented & Verified** | `openai_compat`, `anthropic`, `gemini`, `ollama`, `vllm`, `huggingface`, `mock_lab` + `AdapterCapabilities` + entry-point loader | **P1:** Add real `httpx.MockTransport` tests for streaming, error/429 retry-after, & rate-limit handling across every adapter |
| **Live Cloud API Integration Tests** | **Environment Gap** | All HTTP adapters tested with `httpx.MockTransport` and FastAPI `TestClient` | **External:** Run opt-in sandbox smoke tests once org test API keys are provisioned |
| **Browser-Based Chatbot Assessment (Playwright)** | **Environment Gap** | `playwright` is not installed in this environment; API/HTTP testing works | **P2 (Optional):** Add optional `tirllm[browser]` extra + Playwright DOM escaping/chat-widget driver |
| **LangChain / LlamaIndex Integration** | **Partial** | `custom_app`/HTTP contracts cover them indirectly; no dedicated SDK wrappers | **P2:** Add optional `tirllm[frameworks]` wrapper adapters importing chains/tools |
| **Cross-Platform (Windows / Linux / macOS / iOS)** | **Partial / Env Note** | Tested on Windows Python 3.14; uses `pathlib`/UTF-8 throughout | **P1:** Add GitHub Actions CI matrix running `ruff` + `pytest` on Windows, Ubuntu, and macOS. *(iOS cannot natively host FastAPI/CLI.)* |
| **Install, Upgrade, Rollback & Release Notes** | **Implemented & Verified** | `docs/GAP_AUDIT_M01_M20.md`, `docs/VALIDATION_SPEC.md`, `docs/OPERATIONAL_MANUAL.md`, `docs/UPGRADE_ROLLBACK.md`, `docs/RELEASE_NOTES.md` | **P2:** Add `docs/API_CLI_REFERENCE.md` auto-generated from OpenAPI + Typer help |
| **Type Checking (`mypy`) & Linting (`ruff`)** | **Partial** | `ruff check src tests` passes (0 errors) | **P1:** Run `mypy src` cleanly and fix any strict type issues |
| **Clean Test Output (Warnings)** | **Partial** | 29 passed, 0 failed; 2 minor warnings (`StarletteDeprecationWarning`, `PytestCollectionWarning` on `TestOutcome`) | **P2:** Suppress/rename non-test collection warning in `pyproject.toml` |
| **CLI `tirllm scan --scenarios`** | **Partial** | `examples/custom_scenarios.yaml` exists, loaded only from default catalogue | **P2:** Add `--scenarios <path>` option on `tirllm scan` |

---

## 3. Recommended Furtherance Roadmap (Next Sprint Order)

1. **Sprint 1 — Operational Completeness (`P1`, High ROI, Zero Architectural Rewrite)**
   - Implement `tirllm monitor run-due` + drift calculation (`M29`).
   - Populate real `pass_rate`, `isolation_score`, `grounding_score`, and `avg_latency_ms` in `M28` benchmarks.
   - Wire `inspect_tls_endpoint()` into `M26` online runs.
   - Add `HTTPRAGAdapter` `/rag/ingest` & `/rag/delete` lifecycle endpoints (`M22`) and `X-User-Id` propagation (`M27`).
   - Enforce optional `TIRLLM_AUTH_REQUIRED=1` RBAC checks on all mutating API routes + add engagement workflow transition route (`M5`/`M30`).
   - Fix `mypy src` issues & add Windows/Linux/macOS CI workflow.
2. **Sprint 2 — Enterprise Ecosystem & Depth (`P1`–`P2`)**
   - Add read-only vector-DB ACL connectors (`pgvector`, `ChromaDB`, `Qdrant`), MCP/LangChain tool-manifest importers, and synthetic regional PII packs (India/EU/US).
   - Add offline `.eml`/HTML snapshot analyzers (`M7`), CORS reflection & OpenAPI diff checks (`M13`), 2-agent delegation lab (`M23`), and industry policy-invariant templates (`M21`).
   - Upgrade dashboard UI with login, benchmarks, schedules, and RBAC tabs (`M30`).
   - Add ReportLab PDF charts, CSV/XLSX export, Ed25519 evidence signing, and `--scenarios` CLI flag.
3. **Sprint 3 — External / Optional Dependencies**
   - Provision sandbox cloud API keys for live-provider CI smoke tests.
   - Optional `tirllm[browser]` Playwright extra for live web-chatbot DOM assessment.
   - Formal governance decision on how Staarken Infosec manages assessor-authored, engagement-authorized test suites loaded through `CustomTestSpec` v2 (keeping offensive/weaponized payloads out of the core repository).
