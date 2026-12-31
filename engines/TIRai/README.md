# TIRai v1.1.0

Centralized AI Security Assessment and LLM Penetration Testing orchestration platform for the **Staarken / TIR** ecosystem.

> **Guiding Principle:** *One TIRai platform, multiple assessment engines, one verification process, and one common reporting standard.*

## Key Capabilities

- **Modular, Engine-Independent Core:** Hexagonal architecture (`domain`, `contracts`, `ports`, `application`) with AST-enforced import boundaries and zero engine dependencies in `pyproject.toml`.
- **Isolated Engine Adapters:** Separate out-of-process adapters and locked runtimes for **NVIDIA Garak `v0.18.0`**, **Promptfoo `0.128.0`**, and **Microsoft PyRIT `1.2.1`** — plus `mock_reference` and `_template/` for integrating future engines with zero core edits.
- **Governance & Evidence Security:** Fail-closed authorization gate, DNS-resolved SSRF/scope guard, `offline_strict`/`local_only`/`approved_egress` policies, loopback `CountingProxy` budgets with core-side header injection, AES-256-GCM encrypted immutable Evidence Vault, deterministic secret redaction, RBAC, and SHA-256 hash-chained audit logs.
- **Normalized Findings, Verification & Risk:** Versioned `tirai.finding/1.0.0` schema, multi-signal duplicate correlation (preserving all raw detections), deterministic `tirai.risk/1.0.0` rubric, Tier-2 auto-verification, and Tier-3 human review with dual review for `High`/`Critical` findings.
- **AI-Native Reporting Standard (`tirai.ai_report/1.0.0`) — HTML, JSON & PDF:** Purpose-built AI/LLM security report schema featuring AI system profiles, OWASP LLM Top 10 (2025) coverage matrix, release readiness verdict (`READY`, `CONDITIONAL_RELEASE`, `HOLD_REMEDIATION`, `PENDING_REVIEW`), AI Risk Index, multi-turn transcripts, and prioritized guardrail roadmap — exported offline to **AI JSON (`ai_json`)**, rich interactive zero-CDN **HTML (`html`)**, executive multi-page **PDF (`pdf`, ReportLab)**, plus `tir_json`, `sarif` (`2.1.0`), formula-safe `csv`, and `markdown`.
- **Interactive, User-Friendly Operator Console:** Zero-CDN sidebar web workspace at `/` (`tirai serve`) with guided engagement & target setup, one-click connectivity validation, assessment launcher, verification/review queue, one-click HTML/JSON/PDF report exports & downloads, and live audit/vault checks.

## Installation

```powershell
# Windows (core + isolated Garak, PyRIT, Promptfoo)
.\scripts\install.ps1 -WithEngines
```

```bash
# Linux / macOS
./scripts/install.sh --with-engines
```

For core-only install (no engine downloads): omit `-WithEngines` / `--with-engines`.  
Optional team deployment with PostgreSQL 16: see [docker-compose.yml](docker-compose.yml) and [.env.example](.env.example).

## Quick Start

```powershell
$env:PYTHONPATH = "src"
python scripts\verify_install.py
python -m tirai list-adapters
python -m tirai validate-target --use-mock-target
python -m tirai demo-run
python -m tirai correlate
python -m tirai findings
python -m tirai generate-report --format all --final
python -m tirai verify-evidence
python -m tirai verify-audit
python -m tirai serve   # Operator Web UI at http://127.0.0.1:8080/
```

## Documentation

- [Architecture Specification](docs/architecture.md)
- [Developer & Adapter Authoring Guide](docs/developer_guide.md)
- [End-User Operator Manual](docs/operator_manual.md)
- [Security, Governance & Evidence Model](docs/security_model.md)
- [Release Notes v1.0.0](docs/release_notes_v1.0.0.md)
- [Changelog](CHANGELOG.md)
- [Sample Assessment Bundle](samples/sample_engagement/README.md)
