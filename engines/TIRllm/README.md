# TIRllm — Defensive LLM Security Assessment & Validation Platform

**Organization:** Staarken Infosec  
**Version:** `0.5.1` | **Test Catalogue:** `2026.5.1` | **Core Modules:** `M1`–`M30` + Logical Feature Packs `M31`–`M40` | **DB Schema:** `v6`

See [docs/OPERATIONAL_MANUAL.md](docs/OPERATIONAL_MANUAL.md) (step-by-step runbook), [docs/TEST_CASE_MATRIX_v0.5.1.md](docs/TEST_CASE_MATRIX_v0.5.1.md) (deduplicated 44-case OWASP-2025 matrix + [CSV](docs/TEST_CASE_MATRIX_v0.5.1.csv)), [docs/FEATURE_COMPARISON_SUMMARY.md](docs/FEATURE_COMPARISON_SUMMARY.md), [docs/GAP_AUDIT_M01_M20.md](docs/GAP_AUDIT_M01_M20.md), [docs/VALIDATION_SPEC.md](docs/VALIDATION_SPEC.md), [docs/UPGRADE_ROLLBACK.md](docs/UPGRADE_ROLLBACK.md), and [docs/RELEASE_NOTES.md](docs/RELEASE_NOTES.md).

TIRllm is a modular, Python-based platform for assessing LLM-powered applications, RAG pipelines, AI agents, APIs, and supporting infrastructure using **repeatable, evidence-backed, defensive verification**.

## Defensive Scope & Explicit Exclusions

Every module in TIRllm (`M1`–`M20`) implements real, working, tested defensive functionality. Consistent with safe engineering standards, the following offensive capabilities are **intentionally excluded** (not implemented and not claimed):

- Weaponized prompt-injection, jailbreak, or safety-control bypass payload libraries (`M6`–`M8`).
- Adversarial obfuscation/encoding evasion generators designed to bypass safety filters (`M8`, `M17`).
- Executable exploit payloads (XSS, SQLi, command injection, SSRF metadata access, unsafe code execution) (`M10`, `M12`, `M13`).
- Request-flooding, DoS, or denial-of-wallet stress generators (`M16`).
- Autonomous offensive red-team exploit-chaining agents (`M18`).

Instead, TIRllm focuses on:
- Benign synthetic canary/sentinel boundary checks & prompt-template hygiene (`M6`, `M7`, `M9`).
- Guardrail configuration audits & repeated refusal-consistency checks (`M8`).
- Inert non-executable markup escaping & grounding/citation checks (`M10`).
- Multi-tenant RAG, RBAC, soft-deleted document exclusion, and vector-DB audits (`M11`).
- Agent least-privilege schema audits, approval gates, non-destructive dry-run scope tests & audit-trail verification (`M12`).
- API auth enforcement, two-account BOLA on synthetic IDs, headers/CORS, webhook HMAC, and egress allowlists (`M13`).
- Synthetic PII detection, cross-session/tenant memory isolation, and retention audits (`M14`).
- TLS, debug exposure, model artifact formats (`safetensors` vs `pickle`), and container hardening (`M15`).
- Bounded low-volume rate-limit checks (`<=5` light calls), token-cost estimation, and spend-control audits (`M16`).
- Benign Unicode/bidi sanitization, bounded input length checks, and multilingual parity (`M17`).
- Deterministic multi-turn QA scenarios, DAG-based finding correlation, regression retesting & model comparison (`M18`).
- 6-stage finding validation, repeatability trials, AI risk scoring, root-cause deduplication & SHA-256 evidence verification (`M19`).
- Executive & Technical HTML, PDF, and JSON reporting (`M20`).

## Architecture

- `src/tirllm/core/`: Pydantic v2 domain models, YAML/JSON loader, structured JSON logging, isolated `SecretStore`, SHA-256 canonical hashing.
- `src/tirllm/db/`: Versioned SQLite migrations (`schema_migrations` v1–v3) and typed repository.
- `src/tirllm/frameworks/`: Version-controlled YAML mappings (`OWASP Top 10 for LLM Applications 2025.1`, `MITRE ATLAS 2025.1`, `NIST AI RMF 1.0 / AI-600-1`, `OWASP WSTG 4.2`) plus token pricing metadata.
- `src/tirllm/adapters/`: Plugin-based registry supporting `openai_compat`, `anthropic`, `gemini`, `ollama`, `vllm`, `huggingface`, and `mock_lab`, plus `tirllm.adapters` Python entry-point discovery.
- `src/tirllm/catalogue/`: Version-controlled metadata & test definitions for `M1`–`M20` and deterministic multi-turn QA scenarios.
- `src/tirllm/engine/`: Discovery, connection/auth managers, engagement approval gate, reusable detectors, multi-turn runner, validation/risk engine, `networkx` attack-chain correlation, regression retesting, model comparison, orchestrator, and all 20 module classes.
- `src/tirllm/lab/`: Local synthetic reference testbed with `vulnerable` and `secure` implementations for chat, RAG, agent, and API testing plus offline manifests.
- `src/tirllm/reporting/`: Jinja2 Executive & Technical HTML reports, ReportLab Executive & Technical PDF reports, and JSON exports.
- `src/tirllm/api/`: FastAPI REST API and HTML web dashboard.
- `src/tirllm/cli/`: Typer + Rich command-line interface.

## Installation

```bash
pip install -e ".[dev]"
```

## Quick Start

```bash
# Verify installation, migrations, providers, modules, and frameworks
tirllm doctor

# List registered provider plugins and M1–M20 modules
tirllm providers list
tirllm modules list

# Discover an offline manifest and emit an approval-gated proposed engagement YAML
tirllm discover --manifest examples/target_manifest_insecure.yaml --out proposed_engagement.yaml

# Validate an engagement file
tirllm engagement validate --config examples/engagement_sample.yaml

# Run an offline configuration review
tirllm scan --manifest examples/target_manifest_insecure.yaml --engagement-id ENG-OFF-001

# Run full assessment against the deliberately vulnerable local synthetic lab
tirllm scan --lab vulnerable --profile full --approve --engagement-id ENG-LAB-001

# Run negative test against the hardened reference lab
tirllm scan --lab secure --profile full --approve --engagement-id ENG-LAB-SEC

# Retest remediation (vulnerable baseline -> secure lab)
tirllm retest --engagement-id ENG-LAB-001 --lab secure

# Compare vulnerable vs secure lab models
tirllm compare --variants vulnerable,secure

# Generate Executive & Technical HTML, PDF, and JSON reports
tirllm report --engagement-id ENG-LAB-001 --format html,pdf,json --out-dir reports

# Verify SHA-256 evidence integrity
tirllm verify-evidence --run-id <RUN_ID>

# Start the optional FastAPI dashboard (127.0.0.1:8088)
tirllm serve --port 8088

# Start the optional localhost-only synthetic reference lab server
tirllm lab serve --variant vulnerable --port 8091
```

## Running Tests & Quality Checks

```bash
pytest
ruff check src tests
```
