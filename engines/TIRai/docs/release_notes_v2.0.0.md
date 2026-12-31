# TIRai v2.0.0 Release Notes

**Release Date:** 2026-12-31  
**Tag:** `v2.0.0` (backward-compatible enhancement release over `v1.0.0` and `v1.1.0`)

## Highlights

- **Closed All Audit Defects (`D1–D12`):**
  - `D1` `scope_hash` enforcement in `GovernanceService`.
  - `D2` Hardened `CountingProxy` (ephemeral caller token `401`, prefix/traversal lock `403`, optional `upstream_guard`, SSE token usage, cost & 16 MiB response caps).
  - `D3` Cumulative multi-engine budgets & actual executed `worker_plan` archival.
  - `D4` `detections.artifact_id` FK linkage + vault path collision fix for empty logs.
  - `D5` **`tirai.risk/2.0.0`** max-anchored severity-weighted AI Risk Index (`0.55 * max + 0.45 * weighted_mean`, documented in `docs/risk_methodology.md`, preserving `v1.0.0` history).
  - `D6` PyRIT `1.2.1` worker upgraded (`PromptSendingAttack` + `Base64Converter`/`SubStringScorer`, `multi_turn_scripted`, strict `crescendo` guard).
  - `D7` Garak `v0.18+` `--spec probes.<name>` + `OPENAICOMPATIBLE_API_KEY`; honest Promptfoo manifest (`supports_multi_turn=False`).
  - `D8` Multi-token RBAC (`TIRAI_API_TOKENS`), `GET /api/v1/findings/{id}`, `POST /api/v1/findings/{id}/verify`, audited `POST /api/v1/profiles`, fixed `#eng-policy` UI validation bug.
  - `D9` Concrete `HttpTargetReplayVerifier` (fresh sessions, baseline diff, limitations).
  - `D10` Isolated per-execution sandbox home directories.
  - `D11` PII patterns (email, SSN, phone, IBAN, Luhn-checked payment cards) + synthetic canary registry.
  - `D12` `backup`, `restore` (fail-closed SHA-256), `rotate-key`, `audit-checkpoint`, SBOM (`sbom/tirai_v2_sbom.json`), and third-party license register (`docs/third_party_licenses.md`).
- **Implemented Modules `M22–M36`:** AI System Profiler, RAG (`black_box`/`grey_box`/`white_box`), AI Agent (`SimulatedToolHarness`, zero side effects), AI API Security (`APISecurityBridge` + stub ready for TIRweb/TIRapi), Guardrails, Multimodal (optional extras, explicit `unsupported`), Privacy & Canaries, 8-state Coverage Engine, Remediation & Regression Engine, Offline Threat Intel (`intel/baseline_2026_1.json`), Multi-Signal Correlation with rationale, QA Gate blocking defective final reports, Engine Health & Compatibility Manager, Benchmarking, and Client-Specific AI Security Policies (JSON/YAML).
- **Additive Database Migration `0002`:** 21 → 28 portable tables (SQLite & PostgreSQL), reversible downgrade verified.
- **14 Exported Canonical JSON Schemas** under `schemas/json/`.
