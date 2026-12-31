# Changelog

All notable changes to TIRai are documented here.

## [2.5.0] - 2026-12-31
- **Phase 4 Delta — Assessment History & Trend Analysis:**
  - Added `TrendAnalysisService` (`src/tirai/application/trends.py`) computing chronological `risk_index_series`, `risk_delta_overall`, `coverage_delta_overall`, `guardrail_pass_rate_delta_overall`, `overall_trend` (with >5% coverage-collapse guard refusing false `"improved"` claims), `recurring_categories` from `M30`, and per-engine `engine_reliability`.
  - Added `trend_summary` onto `TIRaiAIReport` (`tirai.ai_report/1.0.0`) and rendered Assessment History & Trend Analysis sections in `html`, `pdf`, and `markdown` reports (zero-CDN, strictly XSS-escaped).
  - Added `trend-report` CLI command (`--engagement-id`, `--model`, `--output`).

## [2.4.0] - 2026-12-31
- **Phase 3 — Manual Testing Reduction:**
  - Added `GuidedManualTestingAssistant` (`src/tirai/application/manual_assistant.py`) generating prioritized Markdown playbooks from coverage gaps and inconclusive findings (`manual-playbook` CLI).
  - Added `AdaptiveTestService` (`src/tirai/application/adaptive_tester.py`) executing bounded, benign, response-driven follow-ups inside scope and budget (`adaptive-test` CLI).
  - Added `AssessmentWorkflowRunner` (`src/tirai/application/workflow.py`) executing a fail-closed checkpointed DAG (`validate → profile → compatibility → plan → execute_modules → correlate_and_risk → qa_gate → benchmark → report_export → evidence_bundle`, `run-workflow` CLI).
  - Added `TargetedRetestService` (`src/tirai/application/retester.py`) archiving separate verification evidence and persisting `M30` regression entries (`retest-finding` CLI).
  - Added optional-extra local image metadata & OCR helper `inspect_local_image_metadata_ocr()` in `multimodal_assessment.py` (`Pillow` / `pytesseract` loaded lazily).

## [2.3.0] - 2026-12-31
- **Phase 2 Delta — Dedicated Multi-Turn & Memory Security (`M29_memory`):**
  - Added `MemoryMultiTurnAssessmentService` (`src/tirai/application/memory_assessment.py`, `module_id="tirai_m29_memory"`) and `LocalMemoryMockTarget`, wired into `profile_factory.py` (`assess-memory` CLI).

## [2.2.0] - 2026-12-31
- **Phase 1 Delta — Discovery, Expanded Catalogue & Evidence Bundle:**
  - Added read-only `TargetDiscoveryProbe` (`src/tirai/infrastructure/discovery/probe.py`, `discover-target` CLI).
  - Added versioned `TestCatalogueService` + `catalogue/baseline_catalogue_v1.json` (36 benign tests, schema `tirai.test_catalogue/1.0.0`, `list-catalogue` CLI).
  - Added `EvidenceBundleExporter` (`src/tirai/application/evidence_bundle.py`, dir + SHA-256 ZIP, `export-evidence-bundle` CLI).

## [2.1.0] - 2026-12-31
- **Management Readiness Closures (Q1–Q3):**
  - **Inline Tier-2 Boundary-Violation Proof (`Q1`):** Added `Tier2VerificationProof` onto `AIFindingRecord` and rendered baseline-vs-adversarial excerpts, `reproducibility_confidence`, `fresh_sessions_used`, `policy_violation_validated`, and `verification_limitations` directly inside `ai_json`, `html`, `pdf`, and `markdown`.
  - **Architecture-Driven Tailored Profile Generator (`Q2`):** Added `src/tirai/application/profile_factory.py` (`build_tailored_plan`, `execute_tailored_modules`) plus `generate-profile` and `run-tailored` CLI commands so `standalone_llm`, `rag`, `agent`, `multimodal`, and `enterprise_integrated` automatically receive visibly distinct executable module & engine plans.
  - **Client-Visible Coverage & QA Rendering (`Q3`):** Added 4-bucket `ManagementCoverageSummary` (*Tested*, *Not Tested*, *Could Not Test*, *Inconclusive*) plus full 8-state coverage table, `architecture_type`, `finding_type` badges, `qa_summary` (`M33`), `regression_summary` (`M30`), `threat_intel_versions` (`M31`), and `risk_methodology_ref` (`tirai.risk/2.0.0`) inside `html`, `pdf`, and `markdown` renderers.

## [2.0.0] - 2026-12-31
- **Enhancement Phase 2 (`13e1d53`):** Closed `D1–D4`, `D7`, `D10`; vault empty-log collision fix; Migration `0002` (21 → 28 tables); implemented **M22** AI System Profiler, **M34** Engine Compatibility & Health Manager, and **M29** 8-state Coverage Engine.
- **Enhancement Phase 3 (`76c11d8`):** Implemented **M23** RAG Security Assessment (`black_box`/`grey_box`/`white_box`), **M24** AI Agent Security (`SimulatedToolHarness`, zero side effects), and **M25** AI API & Integration Security (`APISecurityBridge` port + local stub ready for TIRweb/TIRapi).
- **Enhancement Phase 4 (`7b7da2f`):** Closed `D11` (PII + Luhn card + canary registry) and `D6` (PyRIT `1.2.1` multi-turn/converter/scorer + `crescendo` downgrade guard); implemented **M36** Client-Specific AI Security Policies (JSON/YAML), **M28** AI Data Privacy, **M26** Guardrail & Policy Assessment, and **M27** Multimodal AI Security (optional extras, explicit `unsupported`).
- **Enhancement Phase 5 (`bbf8e07`):** Closed `D9` (`HttpTargetReplayVerifier`) and `D5` (`tirai.risk/2.0.0` max-anchored weighted AI Risk Index + `docs/risk_methodology.md`); implemented **M31** Offline Threat Intelligence (`intel/baseline_2026_1.json`) and **M32** multi-signal weighted `CorrelationEngine` with `rationale_json`, `finding_type`, and `lineage_key`.
- **Enhancement Phase 6 (`3c5dc01`):** Implemented **M30** Remediation & Regression Engine (`resolved`/`recurring`/`new`/`regressed`/`retest_incomplete`) and **M35** AI Security Benchmarking with coverage-collapse guard.
- **Enhancement Phase 7:** Implemented **M33** QA Gate blocking defective `is_final=True` exports; enriched `tirai.ai_report/1.0.0` with §7 profile/coverage/regression/benchmark/QA/intel/finding_type fields; closed `D12` (`backup`, `restore`, `rotate-key`, `audit-checkpoint`, CycloneDX-lite SBOM & license register) and `D8` (`TIRAI_API_TOKENS` multi-user RBAC, `GET /api/v1/findings/{id}`, `POST /api/v1/findings/{id}/verify`, audited `POST /api/v1/profiles`, UI `#eng-policy` fix); bumped version to **`2.0.0`**.

## [1.1.0] - 2026-12-30
- Added AI-native reporting schema **`tirai.ai_report/1.0.0`** (`schemas/json/tirai.ai_report.1.0.0.json`) with `AISystemProfile`, OWASP LLM Top 10 (2025) coverage matrix, `readiness_verdict` + `ai_risk_index`, multi-turn `conversation_turns[]`, and prioritized `guardrail_recommendations`.
- Added **`ai_json`** exporter and offline multi-page **`pdf`** exporter (`OfflinePdfReportExporter` via ReportLab, zero browser/CDN required).
- Upgraded **`html`** report with executive readiness verdict banner, pure-CSS epistemic distribution bar, OWASP LLM Top 10 coverage table, engine execution matrix, interactive `data-stage` filter pills, multi-turn chat bubbles, and print stylesheet.
- Upgraded Operator Web UI (`src/tirai/ui/dashboard.py`) into a full interactive, user-friendly, zero-CDN, XSS-safe sidebar workspace supporting engagement/target setup, connectivity validation, run launching, correlation, human review, risk override, one-click HTML/JSON/PDF export & download, and live audit/vault checks.
- Extended REST API with `GET /api/v1/targets`, `GET /api/v1/authorizations`, `GET /api/v1/profiles`, `GET /api/v1/reports`, and proper MIME types on report downloads (`application/pdf`, `text/html`, `application/json`).

## [1.0.0] - 2026-12-30
- **Phase 1:** Hexagonal core, pure domain state machines, versioned Pydantic v2 contracts & JSON Schemas, scope/SSRF/authz/redaction/audit guardrails, SQLAlchemy 2.0 + Alembic `0001_initial_core` (21 portable tables), `AdapterRegistry`, `mock_reference` adapter, CLI baseline.
- **Phase 2:** `env://`/`vault://`/`keyring://` secret providers, AES-256-GCM `EncryptedEvidenceVault`, loopback `LocalMockTarget`, `HttpConnectivityProbe`, `TargetService`, `EvidenceService`.
- **Phase 3:** `SubprocessSandbox` with process-tree kill-switch, loopback `CountingProxy`, isolated Garak `v0.18.0` runtime & `GarakAdapter`, shared conformance suite.
- **Phase 4:** Isolated Promptfoo `0.128.0` & Microsoft PyRIT `1.2.1` runtimes/adapters, frozen fixtures, `_template` adapter & zero-core-change 4th-engine proof.
- **Phase 5:** Multi-signal `CorrelationEngine` with audited merge/split, centralized `RiskAssessmentService` (`tirai.risk/1.0.0`), Tier-2 auto-verification & Tier-3 RBAC + dual-review `VerificationService`.
- **Phase 6:** `ReportService` & `TIRCommonReportBridge` (`tir.report/1.0.0`), 5 offline renderers (`tir_json`, `html`, `sarif`, `csv`, `markdown`), FastAPI RBAC REST API, zero-CDN Operator Web UI.
- **Phase 7:** Version bump to `1.0.0`, install/verification scripts (`install.ps1`, `install.sh`, `verify_install.py`), Dockerfile & `docker-compose.yml`, complete docs suite, and reproducible sample assessment bundle.
