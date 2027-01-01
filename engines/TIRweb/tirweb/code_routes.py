"""Code-aware DAST route extraction (CodeAnt AI-style SAST->DAST correlation for FastAPI/Flask/Django/Express/Spring)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

_IGNORED_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build", ".pytest_cache"}
_SCAN_EXTS = {".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".kt"}

_ROUTE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("fastapi", re.compile(r"@\w+\.(get|post|put|delete|patch)\(\s*['\"](/[^'\"]*)['\"]")),
    ("flask", re.compile(r"@\w+\.route\(\s*['\"](/[^'\"]*)['\"](?:[^)]*methods\s*=\s*\[([^\]]+)\])?")),
    ("django", re.compile(r"\b(?:path|re_path)\(\s*['\"]([^'\"]+)['\"]")),
    ("express", re.compile(r"\b(?:app|router)\.(get|post|put|delete|patch|all)\(\s*['\"](/[^'\"]*)['\"]")),
    ("spring", re.compile(r"@(Get|Post|Put|Delete|Patch|Request)Mapping\(\s*(?:value\s*=\s*)?['\"](/[^'\"]*)['\"]")),
]
_AUTH_HINT_RE = re.compile(
    r"(?i)(Depends\(|@login_required|@permission_required|@PreAuthorize|isAuthenticated|verifyToken|authMiddleware|requireAuth|jwt_required|SecurityContext|passport\.authenticate)"
)


def extract_routes_from_source(source_dir: Path | str, max_files: int = 400, max_routes: int = 200) -> dict[str, Any]:
    """Extract backend HTTP/API route definitions and nearby auth hints from source code."""
    root = Path(source_dir)
    if not root.is_dir():
        return {"routes": [], "files_scanned": 0, "frameworks": [], "unauthenticated_candidates": []}

    routes: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    frameworks: set[str] = set()
    files_scanned = 0

    for fp in root.rglob("*"):
        if files_scanned >= max_files or len(routes) >= max_routes:
            break
        if any(part in _IGNORED_DIRS for part in fp.parts):
            continue
        if not fp.is_file() or fp.suffix.lower() not in _SCAN_EXTS:
            continue
        try:
            text = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        files_scanned += 1
        rel = str(fp.relative_to(root)).replace("\\", "/")

        for fw, pat in _ROUTE_PATTERNS:
            for m in pat.finditer(text):
                if fw == "django":
                    method = "ANY"
                    route_path = "/" + m.group(1).lstrip("^/")
                elif fw == "flask":
                    route_path = m.group(1)
                    raw_m = m.group(2) or "'GET'"
                    methods = re.findall(r"['\"]([A-Za-z]+)['\"]", raw_m)
                    method = ",".join(x.upper() for x in methods) if methods else "GET"
                else:
                    method = m.group(1).upper()
                    route_path = m.group(2)

                key = (method, route_path)
                if key in seen:
                    continue
                seen.add(key)
                frameworks.add(fw)
                line_no = text.count("\n", 0, m.start()) + 1
                tail = text[m.start():min(len(text), m.end() + 280)]
                # Stop at the next route decorator so sibling routes never bleed auth hints
                next_dec = re.search(r"\n\s*@(?!login_required|permission_required|PreAuthorize)", tail[1:])
                window = tail[: next_dec.start() + 1] if next_dec else tail
                has_auth = bool(_AUTH_HINT_RE.search(window))
                routes.append({
                    "method": method,
                    "path": route_path,
                    "framework": fw,
                    "file": rel,
                    "line": line_no,
                    "has_auth_hint": has_auth,
                })
                if len(routes) >= max_routes:
                    break

    unauth_candidates = [
        r for r in routes
        if not r["has_auth_hint"]
        and not any(pub in r["path"].lower() for pub in ("/health", "/ping", "/status", "/docs", "/openapi", "/login", "/signup", "/register"))
    ]
    return {
        "routes": routes,
        "files_scanned": files_scanned,
        "frameworks": sorted(frameworks),
        "unauthenticated_candidates": unauth_candidates[:50],
    }
