from __future__ import annotations

"""
TIRad M30 (F2) — Advanced Diagnostics & Self-Test Engine (`doctor`).

Validates: Python runtime, SQLite DB & migrations, config/scope engine,
GR-001..GR-007 guardrails, EvidenceRepository, cryptographic seal support,
report generation, plugin registry, importers, output permissions, and
optional dependencies (WeasyPrint/PDF).
"""

import json
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from tirad import __version__
from tirad.core.database import init_db
from tirad.core.evidence import EvidenceRepository
from tirad.core.guardrails import verify_guardrails
from tirad.core.plugins import build_default_plugin_registry
from tirad.core.schema import Confidence, Finding, FindingStatus, ScanReport, Severity
from tirad.core.scope import ScopeEngine
from tirad.reporting.exporter import export_all_reports, seal_output_directory, verify_workspace_seal


def run_doctor(
    *,
    output_dir: Optional[Path] = None,
    scope_file: Optional[Path] = None,
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    checks: List[Dict[str, Any]] = []

    def _add(name: str, ok: bool, detail: str, *, optional: bool = False) -> None:
        checks.append({"check": name, "passed": bool(ok), "optional": optional, "detail": detail})

    # 1. Python runtime
    py_ok = sys.version_info >= (3, 10)
    _add("python_runtime", py_ok, f"Python {sys.version.split()[0]} (requires >=3.10)")

    # 2. Guardrails AST audit
    gr = verify_guardrails()
    _add("guardrails_ast", gr["passed"], f"violations={gr['violation_count']}, sha256={gr['sha256'][:16]}")

    # 3. ScopeEngine health
    sc = ScopeEngine(scope_file) if scope_file else ScopeEngine.from_lists(allowlist=["10.0.0.0/24"], denylist=["10.0.0.5"])
    sc_ok = sc.is_allowed("10.0.0.10") if scope_file is None else (not sc.invalid_entries)
    if scope_file is None:
        sc_ok = sc_ok and (not sc.is_allowed("10.0.0.5"))
    _add("scope_engine", sc_ok, f"configured={sc.configured}, invalid={len(sc.invalid_entries)}")

    # 4. Plugin registry
    reg = build_default_plugin_registry()
    health = reg.check_health()
    all_healthy = all(v["healthy"] for v in health.values())
    _add("plugin_registry", all_healthy, f"registered={len(health)}, healthy={sum(1 for v in health.values() if v['healthy'])}")

    # 5. Importers importable
    try:
        from tirad.importers import bloodhound, masscan, nmap  # noqa: F401
        _add("importers", True, "nmap, masscan, bloodhound available")
    except Exception as exc:
        _add("importers", False, f"{type(exc).__name__}: {exc}")

    # 6. Output dir permissions + DB + Evidence + Report + Seal self-test in temp dir
    with tempfile.TemporaryDirectory(prefix="tirad_doctor_") as td:
        tmp_p = Path(td)
        try:
            ver = init_db(db_path if db_path else (tmp_p / "doctor.db"))
            _add("sqlite_database_migrations", ver >= 1, f"schema_version={ver}")
        except Exception as exc:
            _add("sqlite_database_migrations", False, f"{type(exc).__name__}: {exc}")

        try:
            repo = EvidenceRepository(tmp_p / "ev")
            repo.store_json({"doctor": "ok"}, provenance={"source": "doctor"})
            ok_int, errs = repo.verify_integrity()
            _add("evidence_repository", ok_int, "SHA-256 roundtrip ok" if ok_int else str(errs))
        except Exception as exc:
            _add("evidence_repository", False, f"{type(exc).__name__}: {exc}")

        try:
            rep_dir = tmp_p / "rep"
            sample = ScanReport(
                engagement_id="DOCTOR", scope_summary="self-test",
                findings=[Finding(finding_id="TIRAD-DOC-001", module="TIRAD-DOC", title="Self Test", asset="localhost", severity=Severity.INFO, confidence=Confidence.HIGH, status=FindingStatus.OBSERVATION, impact="n/a", remediation="n/a", validation_steps=["n/a"])],
            )
            export_all_reports(sample, rep_dir, formats=["html", "json", "csv", "sarif", "cef"])
            seal_output_directory(rep_dir, engagement_id="DOCTOR", hmac_key="doctor-ephemeral")
            ok_seal, seal_errs = verify_workspace_seal(rep_dir, hmac_key="doctor-ephemeral", require_hmac=True)
            _add("report_and_seal_pipeline", ok_seal, "HTML/JSON/CSV/SARIF/CEF + HMAC seal ok" if ok_seal else str(seal_errs))
        except Exception as exc:
            _add("report_and_seal_pipeline", False, f"{type(exc).__name__}: {exc}")

    # 7. Output directory write permission check
    if output_dir is not None:
        try:
            p = Path(output_dir)
            p.mkdir(parents=True, exist_ok=True)
            probe = p / ".tirad_write_probe"
            probe.write_text("ok", encoding="utf-8")
            probe.unlink()
            _add("output_dir_writable", True, str(p))
        except OSError as exc:
            _add("output_dir_writable", False, str(exc))

    # 8. Optional dependency check (WeasyPrint PDF)
    try:
        import weasyprint  # type: ignore[import-not-found]
        _add("optional_pdf_weasyprint", True, f"installed ({getattr(weasyprint, '__version__', 'unknown')})", optional=True)
    except Exception as exc:
        _add("optional_pdf_weasyprint", False, f"not installed ({type(exc).__name__}) — HTML fallback active", optional=True)

    required_passed = all(c["passed"] for c in checks if not c["optional"])
    return {
        "schema": "tirad.doctor.v1",
        "tool_version": __version__,
        "checked_at_utc": datetime.now(timezone.utc).isoformat(),
        "overall_healthy": required_passed,
        "checks_total": len(checks),
        "checks_failed": sum(1 for c in checks if not c["passed"] and not c["optional"]),
        "checks": checks,
    }


def format_doctor_text(report: Dict[str, Any]) -> str:
    lines = [f"TIRad v{report['tool_version']} Doctor — Overall: {'PASS' if report['overall_healthy'] else 'FAIL'}"]
    for c in report["checks"]:
        tag = "OPT" if c["optional"] else ("PASS" if c["passed"] else "FAIL")
        lines.append(f"  [{tag}] {c['check']}: {c['detail']}")
    return "\n".join(lines)
