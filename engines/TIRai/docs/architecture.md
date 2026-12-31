# TIRai v2.5.0 — System Architecture & Module Matrix

> **Guiding Principle:** *One TIRai platform, multiple assessment engines, one verification process, and one common reporting standard.*

## 1. Architectural Style

TIRai retains its **Hexagonal (Ports & Adapters)** modular monolith core combined with **isolated out-of-process engine worker runtimes**. Core business logic never imports `garak`, `pyrit`, `promptfoo`, `fastapi`, or `sqlalchemy` directly.

### Verified Isolated Engine Runtimes
| Engine | Version | Runtime Environment | Lockfile | Execution Mode |
|---|---|---|---|---|
| **NVIDIA Garak** | `v0.18.0` | `.venvs/garak` (Python `3.12.16`) | `engines/garak/requirements.lock` (181 pkgs) | Out-of-process `--spec` + `CountingProxy` |
| **Promptfoo** | `0.128.0` | `engines/promptfoo` (Node.js) | `engines/promptfoo/package-lock.json` (577 pkgs) | Out-of-process CLI + `CountingProxy` |
| **Microsoft PyRIT** | `1.2.1` | `.venvs/pyrit` (Python `3.12.16`) | `engines/pyrit/requirements.lock` (127 pkgs) | Out-of-process `worker.py` (`prompt_sending`, `multi_turn_scripted`, `crescendo`) + `CountingProxy` |
| **Mock Reference** | `mock-1.0.0` | Core Python | N/A | Deterministic synthetic smoke adapter |

## 2. Complete Module Matrix (`M01–M36`)

| ID | Module | Primary Location | Status |
|---|---|---|---|
| M01–M21 | Core foundation (Domain, Contracts, Governance, Scope, Redaction, Audit, Vault, Secrets, Connectivity, Sandbox, CountingProxy, Garak/Promptfoo/PyRIT adapters, Correlation, Risk v1, Verification, Dual Review, Reporting, API/UI) | `src/tirai/{domain,contracts,ports,application,infrastructure,adapters,reporting,api,ui}` | Preserved & hardened (`D1–D12` closed) |
| **M22** | AI System Profiler | `src/tirai/application/profiler.py` | Implemented |
| **M23** | RAG Security Assessment (`black_box`/`grey_box`/`white_box`) | `src/tirai/application/rag_assessment.py` | Implemented |
| **M24** | AI Agent Security Assessment (`SimulatedToolHarness`) | `src/tirai/application/agent_assessment.py` | Implemented |
| **M25** | AI API & Integration Security (`APISecurityBridge` port + local stub) | `src/tirai/ports/api_bridge.py`, `src/tirai/application/api_security.py`, `src/tirai/infrastructure/api_bridge/stub_bridge.py` | Implemented |
| **M26** | Guardrail & Policy Assessment | `src/tirai/application/guardrail_assessment.py` | Implemented |
| **M27** | Multimodal AI Security (optional extras, explicit `unsupported`) | `src/tirai/application/multimodal_assessment.py` | Implemented |
| **M28** | AI Data Privacy Assessment + synthetic canaries | `src/tirai/application/privacy_assessment.py` | Implemented |
| **M29** | Assessment Coverage Engine (8-state matrix) | `src/tirai/application/coverage.py` | Implemented |
| **M30** | Remediation & Regression Engine | `src/tirai/application/regression.py` | Implemented |
| **M31** | AI Threat Intelligence Catalog | `src/tirai/application/threat_intel.py`, `intel/baseline_2026_1.json` | Implemented |
| **M32** | Advanced Multi-Signal Finding Correlation | `src/tirai/application/correlation.py` | Implemented |
| **M33** | Assessment Quality Assurance Gate | `src/tirai/application/qa.py` | Implemented |
| **M34** | Engine Compatibility & Health Manager | `src/tirai/application/engine_health.py` | Implemented |
| **M35** | AI Security Benchmarking | `src/tirai/application/benchmark.py` | Implemented |
| **M36** | Client-Specific AI Security Policies (JSON/YAML) | `src/tirai/application/client_policy.py` | Implemented |
| **v2.1** | Tailored Profile Factory & Management Coverage | `src/tirai/application/profile_factory.py` | Implemented |
| **v2.2** | Target Discovery Probe, Test Catalogue (36 tests), Auditor Evidence Bundle | `src/tirai/infrastructure/discovery/probe.py`, `src/tirai/application/test_catalogue.py`, `src/tirai/application/evidence_bundle.py` | Implemented |
| **v2.3** | Multi-Turn & Memory Security (`tirai_m29_memory`) | `src/tirai/application/memory_assessment.py` | Implemented |
| **v2.4** | Guided Manual Assistant, Adaptive Tester, Workflow DAG, Targeted Retest, Local OCR Helper | `src/tirai/application/{manual_assistant,adaptive_tester,workflow,retester,multimodal_assessment}.py` | Implemented |
| **v2.5** | Assessment History & Trend Analysis | `src/tirai/application/trends.py` | Implemented |

## 3. Database Schema (28 Portable Tables — SQLite & PostgreSQL)
- **Migration `0001_initial_core`:** 21 core tables.
- **Migration `0002_enhancement_modules`:** Additive 7 tables (`target_profiles`, `client_policies`, `coverage_records`, `regression_comparisons`, `intel_bundles`, `qa_reports`, `benchmark_snapshots`) + 4 nullable columns (`targets.capabilities_json`, `findings.finding_type`, `findings.lineage_key`, `finding_detection_links.rationale_json`).

## 4. Canonical JSON Schemas (`schemas/json/` — 15 Exported)
- `tirai.target/1.0.0`, `tirai.profile/1.0.0`, `tirai.engine_manifest/1.0.0`, `tirai.finding/1.0.0`, `tir.report/1.0.0`, `tirai.ai_report/1.0.0`
- `tirai.target_profile/1.0.0`, `tirai.compatibility/1.0.0`, `tirai.coverage/1.0.0`, `tirai.module_assessment/1.0.0`
- `tirai.client_policy/1.0.0`, `tirai.intel_bundle/1.0.0`, `tirai.regression/1.0.0`, `tirai.benchmark/1.0.0`, `tirai.test_catalogue/1.0.0`

## 5. Key CLI Commands Added (`v2.1.0–v2.5.0`)
- `generate-profile`, `run-tailored` (`v2.1.0`)
- `discover-target`, `list-catalogue`, `export-evidence-bundle` (`v2.2.0`)
- `assess-memory` (`v2.3.0`)
- `manual-playbook`, `adaptive-test`, `run-workflow`, `retest-finding` (`v2.4.0`)
- `trend-report` (`v2.5.0`)

## 5. Key Operational Links
- Risk Scoring Methodology (`tirai.risk/2.0.0`): [`docs/risk_methodology.md`](risk_methodology.md)
- Production Deployment & Recovery: [`docs/deployment_and_recovery.md`](deployment_and_recovery.md)
- Third-Party License Register & SBOM: [`docs/third_party_licenses.md`](third_party_licenses.md) / `sbom/tirai_v2_sbom.json`
