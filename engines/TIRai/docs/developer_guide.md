# TIRai v1.0.0 — Developer & Adapter Authoring Guide

## 1. Local Development Setup

```powershell
# Windows (core + isolated Garak, PyRIT, Promptfoo)
.\scripts\install.ps1 -WithEngines
```

```bash
# Linux / macOS
./scripts/install.sh --with-engines
```

For core-only development (no engine installs required for unit/contract/security/UI tests):

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[security,api,dev]"
$env:PYTHONPATH = "src"
pytest -v
ruff check src tests scripts/verify_install.py samples/sample_engagement/generate_sample.py
```

## 2. Database Migrations (Alembic)

- **Never** call `Base.metadata.create_all()` in runtime code.
- All schema changes live under `migrations/versions/` and must stay portable across SQLite (WAL + `PRAGMA foreign_keys=ON`) and PostgreSQL 16+.
- `migrations/env.py` handles SQLAlchemy 2.0 autobegin cleanly so `alembic_version` commits atomically.
- Every migration must pass `tests/migrations/test_alembic_migrations.py` (`upgrade head` → FK enforcement → `downgrade base` → `upgrade head`).

## 3. Adding a New Assessment Engine (Zero Core Changes)

1. Copy `src/tirai/adapters/_template/adapter_template.py` into your package.
2. Implement all 7 methods of `tirai.ports.adapter.EngineAdapter`:
   - `manifest()` — declare supported protocols, offline modes, `categories`, and **`remote_only_categories`** accurately.
   - `probe_runtime()` — detect isolated binary/venv and exact version without importing the engine inside core.
   - `compile_config()` — convert engine-independent `TargetSpec` into a **secret-free** config plan (inject dummy placeholder tokens; `CountingProxy` adds real credentials).
   - `build_invocation()` — emit argv, sanitized env keys, timeout, and expected output artifact filenames.
   - `parse_and_normalize()` — stream raw outputs into `DetectionDraft[]`, preserving raw tags and exact locators (`line:N` or JSONPath).
   - `build_verification_plan()` — optional bounded replay spec.
   - `execute_in_process()` — return `None` for all real engines so execution stays isolated out-of-process.
3. Register the plugin under `[project.entry-points."tirai.adapters"]`:
   ```toml
   [project.entry-points."tirai.adapters"]
   my_engine = "my_pkg.adapter:MyEngineAdapter"
   ```
4. Add frozen output fixtures under `tests/contract/fixtures/` and add your adapter to `tests/contract/test_adapter_conformance.py`.
5. Run `pytest` — `tests/architecture/test_import_boundaries.py` automatically verifies layer purity and adapter isolation.

## 4. Binding the Internal Staarken / TIR Common Reporting Schema

Customize `TIRCommonReportBridge.transform_for_tir(payload)` in `src/tirai/reporting/tir_bridge/bridge.py`. No changes are required in `domain`, `application`, `adapters`, or the other four renderers.

## 5. Test Pyramid

| Suite | Location | Purpose |
|---|---|---|
| Architecture | `tests/architecture/` | AST import boundaries & zero engine deps in core |
| Unit | `tests/unit/` | State machines, contracts, correlation, risk rubric, renderers |
| Contract | `tests/contract/` | Shared adapter conformance, frozen fixtures, 4th-engine proof |
| Security | `tests/security/` | Scope/SSRF, offline blocking, redaction, audit chain, vault tamper, sandbox/proxy |
| Migrations | `tests/migrations/` | Clean upgrade/downgrade & SQLite FK enforcement |
| Integration | `tests/integration/` | Connectivity validator vs `LocalMockTarget`, FastAPI RBAC & UI |
| E2E | `tests/e2e/` | Full CLI/orchestrator lifecycles across Phases 1–6 |
