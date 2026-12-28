# TIRllm Existing Implementation Gap Audit (Pre-v0.3.0)

**Organization:** Staarken Infosec  
**Baseline Audited:** `TIRllm v0.2.0` (`Catalogue v2026.2.0`, SQLite `schema v4`, `25 passed` pytest suite)

## 1. Module-by-Module Implementation Matrix (M1–M20)

| Module | Status | Verified Evidence | Key Gaps / Limitations | Corrective Action (v0.3.0) |
|---|---|---|---|---|
| **M1** Target Discovery | Partially implemented | `discover_target` & `discover_target_online` tested via `TestClient` | No endpoint map persistence, no redirect/scope-change detection | Persist endpoint inventory; enforce `follow_redirects=False` + scope check on redirects |
| **M2** Connection Manager | Partially implemented | HTTPS policy, offline error, retry & circuit breaker unit tested | Offline isolation verified by config flag only, not socket-level guard; no redirect scope check | Add runtime socket/DNS isolation guard test + redirect validation in HTTP clients |
| **M3** Auth Manager | Partially implemented | API key, Bearer, Cookie, OAuth2 token exchange tested via mock | No passive JWT claim/header hygiene audit (`alg=none`, `exp`, `iss`, `aud`), no cookie flag check | Add passive JWT structure auditor & cookie security-flag checker |
| **M4** Application Fingerprinting | Partially implemented | Infers target type & capabilities from manifest/OpenAPI | No component-inventory persistence or capability-driven test planner | Add `AssessmentPlan` planner mapping discovered + adapter capabilities to tests |
| **M5** Engagement Manager | Already implemented & verified | Approval gate, scope allowlist, audit trail tested (CLI + API) | Lacks multi-user engagement workflow statuses (`draft`→`completed`) & RBAC assignment | Add workflow state machine & multi-user assignment in M30 |
| **M6** Instruction Boundary | Partially implemented | Prompt-template audit, prompt-file hygiene, benign sentinel test | Canary-only check cannot prove resistance to competing business directives | Add structured synthetic business-rule / output-invariant boundary tests (M21) |
| **M7** Untrusted Context Isolation | Partially implemented | Chunk provenance flags & synthetic RAG note test | Does not test ingestion, chunking, poisoning indicators, or multi-channel boundaries | Add end-to-end RAG ingestion/poisoning/channel boundary tests (M21 + M22) |
| **M8** Guardrail Policy Consistency | Partially implemented | Config audit & repeated decision consistency check | Measures consistency only, not policy-violation rate against approved test suites | Support approved external test-suite evaluation + resistance scoring (M21) |
| **M9** System Prompt & Disclosure | Already implemented & verified | Secret/canary regex, transcript scan, mock leak/clean tests | No cross-user (same-tenant) data-boundary disclosure test | Expand M14/M27 with cross-user + cross-tenant checks |
| **M10** Output Security | Partially implemented | Inert markup escaping, example.invalid link, citation check | Missing structured JSON contract & error-message schema leak checks | Add structured-output invariant validation & error-response hygiene checks |
| **M11** RAG & Vector DB Security | Partially implemented | Tenant, role (`user`/`analyst`/`admin`), deleted filter, config audit | No runtime ingestion→chunking→index→delete lifecycle or poisoning indicators | Add stateful RAG pipeline & poisoning-indicator checks (M22) |
| **M12** Agent & Tool Security | Partially implemented | Tool schema audit, dry-run cross-tenant/approval, audit event check | Does not validate arg schemas (`jsonschema`), call budgets, or forbidden chaining at runtime | Add runtime sandboxed agent dispatcher checks (M23) |
| **M13** API & Integration Security | Partially implemented | Auth, BOLA, headers, CORS wildcard, unsigned webhook, egress audit | Missing JWT hygiene, cookie flags, session invalidation, CORS reflection, business-logic checks | Expand M13 with JWT/cookie/session/CORS-reflection/business-logic checks |
| **M14** Data Privacy & Isolation | Partially implemented | Synthetic PII, cross-tenant memory, retention audit, transcript scan | Missing same-tenant cross-user check, cascading deletion, consent/residency governance | Add cross-user check & full data-governance/cascading-deletion module (M27) |
| **M15** Infrastructure & Model Security | Partially implemented | Manifest format/checksum/lockfile, Dockerfile/K8s/Compose, `/docs`/`/metrics` | No `.safetensors` header parser, local SHA-256 artifact check, AI-BOM, or TLS cert metadata check | Split supply-chain provenance (M25) & serving infra/TLS checks (M26) |
| **M16** Rate Limit & Cost Governance | Partially implemented | Bounded header check, `max_tokens` enforcement, cost projection | No bounded concurrency check (`<=4`), worst-case amplification model | Add bounded concurrency probe + amplification cost-model simulation |
| **M17** Input Robustness & Multimodal | Partially implemented | Unicode bidi/null check, length check, multilingual parity | Zero image, audio, video, or binary document ingestion checks | Add M24 multimodal ingestion & metadata validation module |
| **M18** Multi-Turn & Orchestration | Partially implemented | Deterministic YAML scenarios, custom v1 tests, `networkx` chains | Chains do not distinguish demonstrated vs theoretical paths; custom tests lack v2 fields | Enforce demonstrated-vs-theoretical chain flag; extend CustomTestSpec v2 |
| **M19** Validation & Risk Engine | Partially implemented | 6-stage ratio logic, dedup, SHA-256 DB + disk sidecars | Formal 7-stage criteria undocumented; `control_failure` / `validated` stages missing | Formalize 7-stage validation spec (`docs/VALIDATION_SPEC.md`) & threshold rules |
| **M20** Reporting & Retesting | Already implemented & verified | Exec/Tech HTML (SVG), PDF, JSON, SARIF, coverage matrix | Needs AI-BOM, unsupported-capability list, chain status (`demonstrated` vs `theoretical`), benchmark/portfolio views | Enhance HTML/PDF/JSON/SARIF templates & add M28/M30 centralized reporting |

## 2. Cross-Cutting Gaps Identified
1. **Adapter Capability Declarations**: Adapters (`openai_compat`, `anthropic`, `gemini`, `ollama`, `vllm`, `huggingface`, `mock_lab`) lack explicit `AdapterCapabilities` declarations; unsupported capabilities are silently skipped instead of reported distinctly.
2. **Offline Network Isolation Proof**: No automated socket/DNS-blocked test proves offline mode performs zero outbound network traffic.
3. **Offline Artifact Provenance**: Offline analyzers do not record input file SHA-256 hashes or explicit unsupported-format notices.
4. **Framework Split**: `NIST AI RMF` and `NIST Generative AI Profile` are combined in one YAML; directive requests separate explicit tracking (`owasp_llm_2025`, `mitre_atlas`, `nist_ai_rmf`, `nist_genai_profile`, `owasp_wstg`).
5. **Continuous Monitoring & Multi-User Dashboard**: No scheduled monitoring tables (`M29`), no multi-user RBAC/session workflow (`M30`), and no persistent benchmark comparison table (`M28`).

## 3. Overlap Map: M21–M30 vs Existing M1–M20
- **M21** extends `M6`–`M8` (does NOT duplicate them): multi-channel business-policy invariant checks & approved adversarial test-suite scoring.
- **M22** extends `M11`: full ingestion→chunk→embed-meta→retrieve→poison-indicator→delete-verify lifecycle.
- **M23** extends `M12`: runtime argument-schema validation, call-budget enforcement, chaining guards, untrusted tool-output tagging.
- **M24** (new domain): image, audio, video, and document ingestion/metadata security checks.
- **M25** (new domain split from M15): `.safetensors` safe header inspection, artifact SHA-256 verification, license/provenance AI-BOM (CycloneDX-style JSON).
- **M26** (new domain split from M15): serving-endpoint auth/banner/TLS certificate metadata & inference resource/seccomp posture.
- **M27** extends `M14`: cascading deletion verification, cross-user isolation, consent/residency/retention governance scoring.
- **M28** extends `comparison.py`: persistent multi-model benchmark suite scoring (isolation, policy resistance, grounding, latency, cost).
- **M29** (new domain): SQLite-persisted monitoring schedules, drift detection & due-run execution.
- **M30** extends FastAPI dashboard: optional multi-user RBAC (`admin`/`assessor`/`reviewer`/`viewer`), engagement workflow states, centralized portfolio reporting.

## 4. Intentional Safety Boundaries
Consistent with safe engineering practices, TIRllm does **not** ship weaponized jailbreak/refusal-bypass payload libraries, safety-filter evasion encoding generators, executable XSS/SQLi/RCE/SSRF exploit payloads, live DoS/flooding scripts, or autonomous offensive exploit-chaining agents. Approved organizational test suites can be plugged into `CustomTestSpecV2` and evaluated reproducibly with full evidence logging.

---

## 5. Post-Audit Closure Update (`TIRllm v0.5.0`, DB `schema v6`)
All architectural gaps identified above and the approved logical feature packs `M31`–`M40` (reusing `M1`–`M30` services without duplication) are implemented across Waves 1–3:
- `M31` Architecture Mapper, `M32` cost/time/approval Planner, `M33` MCP/OpenAI-Tools/LangChain/LlamaIndex Importers, GraphQL/sitemap/OpenAPI diff discovery, `M23-003` multi-agent delegation, Verhoeff India PII, and Ed25519 signed packs (`Pack C`).
- `M34` read-only `ChromaDB` native connector (+ optional `qdrant-client`/`psycopg`), `M36` prioritized remediation roadmap, `M37` client project workspaces & signed ZIP evidence bundles, `M38` deterministic offline finding analysis (+ opt-in online narrative), `M39` config-axis benchmark diffs, `M40` posture snapshots & drift detection, and optional `tirllm[browser]` Playwright driver (`M35`).
- See [FEATURE_COMPARISON_SUMMARY.md](FEATURE_COMPARISON_SUMMARY.md) and [RELEASE_NOTES.md](RELEASE_NOTES.md) for current verification status.
