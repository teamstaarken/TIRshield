"""Security posture scoring (0-100), WSTG v4.2 traceability matrix, and optional external sidecar detection."""

from __future__ import annotations

import re
import shutil
from typing import Any

_WSTG_ID_RE = re.compile(r"WSTG-([A-Z]{4})-(\d{2})")
_WSTG_CATEGORIES: dict[str, str] = {
    "INFO": "4.1 Information Gathering",
    "CONF": "4.2 Configuration & Deployment",
    "IDNT": "4.3 Identity Management",
    "ATHN": "4.4 Authentication",
    "ATHZ": "4.5 Authorization",
    "SESS": "4.6 Session Management",
    "INPV": "4.7 Input Validation",
    "ERRH": "4.8 Error Handling",
    "CRYP": "4.9 Weak Cryptography",
    "BUSL": "4.10 Business Logic",
    "CLNT": "4.11 Client-Side",
    "APIT": "4.12 API Testing",
}
_SEV_PENALTY: dict[str, float] = {
    "Critical": 18.0,
    "High": 10.0,
    "Medium": 4.0,
    "Low": 1.5,
    "Info": 0.0,
}


def compute_security_posture_score(
    results: list[dict[str, Any]],
    *,
    reachable: bool = True,
) -> dict[str, Any]:
    """Compute a transparent 0-100 Web Security Score (TopScan-style). Never returns 100 on unreachable targets."""
    if not reachable or not results:
        return {
            "score": None,
            "grade": "Incomplete",
            "reason": "Target unreachable or zero checks executed — score withheld rather than reporting 100.",
            "penalty_total": 0.0,
            "coverage_pct": 0.0,
        }

    penalty = 0.0
    automated_or_conclusive = 0
    for chk in results:
        status = str(chk.get("status") or "").upper()
        if status in {"FAIL", "NO_ISSUES_FOUND", "HYBRID_REVIEW"} or int(chk.get("bindings_executed") or 0) > 0:
            automated_or_conclusive += 1
        for f in chk.get("findings") or []:
            if isinstance(f, dict):
                sev = str(f.get("severity") or "Info")
                conf = str(f.get("confidence") or "CONFIRMED").upper()
                factor = 1.0 if conf == "CONFIRMED" else 0.5
                penalty += _SEV_PENALTY.get(sev, 0.0) * factor

    coverage_pct = round((automated_or_conclusive / max(1, len(results))) * 100.0, 1)
    # Apply modest coverage confidence cap only when <25% executed
    raw_score = max(0.0, round(100.0 - min(95.0, penalty), 1))
    grade = (
        "A" if raw_score >= 90 and coverage_pct >= 50
        else ("B" if raw_score >= 75
              else ("C" if raw_score >= 60
                    else ("D" if raw_score >= 40 else "F")))
    )
    if coverage_pct < 25 and grade == "A":
        grade = "B (Limited Coverage)"
    return {
        "score": raw_score,
        "grade": grade,
        "penalty_total": round(penalty, 1),
        "coverage_pct": coverage_pct,
        "reason": f"Derived from atomic finding severity/confidence weights across {len(results)} checks ({coverage_pct}% executed).",
    }


def build_wstg_traceability_matrix(results: list[dict[str, Any]]) -> dict[str, Any]:
    """Summarize execution status by OWASP WSTG v4.2 category (4.1 - 4.12)."""
    cats: dict[str, dict[str, Any]] = {}
    mapped_ids: set[str] = set()
    for chk in results:
        blob = f"{chk.get('title', '')} {' '.join(str(x) for x in (chk.get('global_compliance') or []))}"
        ids = sorted({f"WSTG-{m.group(1)}-{m.group(2)}" for m in _WSTG_ID_RE.finditer(blob)})
        if not ids:
            continue
        status = str(chk.get("status") or "").upper()
        for wid in ids:
            mapped_ids.add(wid)
            code = wid.split("-")[1]
            cat_label = _WSTG_CATEGORIES.get(code, code)
            entry = cats.setdefault(cat_label, {
                "category": cat_label,
                "total": 0,
                "fail": 0,
                "passed": 0,
                "hybrid_review": 0,
                "manual_required": 0,
                "inconclusive": 0,
            })
            entry["total"] += 1
            if status == "FAIL":
                entry["fail"] += 1
            elif status == "NO_ISSUES_FOUND":
                entry["passed"] += 1
            elif status == "HYBRID_REVIEW":
                entry["hybrid_review"] += 1
            elif status == "MANUAL_REQUIRED":
                entry["manual_required"] += 1
            else:
                entry["inconclusive"] += 1
    return {
        "standard": "OWASP WSTG v4.2",
        "total_mapped_ids": len(mapped_ids),
        "categories": [cats[k] for k in sorted(cats)],
    }


def detect_optional_sidecars() -> dict[str, dict[str, Any]]:
    """Detect optional DAST sidecars (OWASP ZAP, Playwright, Nuclei, testssl.sh, Trivy) without failing offline."""
    binaries = {
        "nuclei": ("nuclei", "Template-based DAST (BOLA, exposures, SSRF, injection)"),
        "trivy": ("trivy", "SCA / SBOM dependency scanning"),
        "testssl.sh": ("testssl.sh", "Deep TLS cipher/protocol analysis"),
        "owasp_zap": ("zap-baseline.py", "Optional OWASP ZAP baseline/API scan sidecar"),
        "owasp_zap_sh": ("zap.sh", "Optional OWASP ZAP full daemon sidecar"),
    }
    out: dict[str, dict[str, Any]] = {}
    for key, (exe, desc) in binaries.items():
        found = shutil.which(exe)
        out[key] = {"installed": bool(found), "path": found or "", "description": desc}
    try:
        import playwright  # noqa: F401
        out["playwright_spa"] = {"installed": True, "path": "python:playwright", "description": "Optional headless SPA crawler"}
    except ImportError:
        out["playwright_spa"] = {"installed": False, "path": "", "description": "Optional headless SPA crawler (pip install playwright)"}
    return out
