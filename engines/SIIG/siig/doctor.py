"""Environment preflight checks shared by `siig doctor` and `/api/doctor`."""

from __future__ import annotations

import importlib
import importlib.metadata
import os
import sys
import tempfile
from pathlib import Path

from siig import __version__
from siig.collectors.declarative import DATA_DIR, load_declarative_registry
from siig.config import SIIGSettings, get_settings
from siig.schemas import DoctorCheck, DoctorReport

REQUIRED_MODULES: tuple[tuple[str, str], ...] = (
    ("pydantic", "pydantic"),
    ("dns", "dnspython"),
    ("httpx", "httpx"),
    ("bs4", "beautifulsoup4"),
    ("yaml", "PyYAML"),
    ("fastapi", "fastapi"),
    ("uvicorn", "uvicorn"),
    ("jinja2", "Jinja2"),
    ("rich", "rich"),
)

EXCLUDED_THIRD_PARTY_PACKAGES: tuple[tuple[str, str], ...] = (
    ("phonenumbers", "removed external phone library"),
    ("holehe", "GPL-3.0"),
    ("ignorant", "GPL-3.0"),
    ("blackbird", "CC BY-NC-SA 4.0"),
)


def _check_writable_dir(path: Path, label: str) -> DoctorCheck:
    try:
        path.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=path, prefix=".siig_probe_", delete=True) as tmp:
            tmp.write(b"ok")
        return DoctorCheck(
            name=label,
            category="storage",
            status="ok",
            detail=f"Writable: {path}",
        )
    except OSError as exc:
        return DoctorCheck(
            name=label,
            category="storage",
            status="fail",
            detail=f"Not writable ({path}): {exc}",
        )


def run_doctor(settings: SIIGSettings | None = None) -> DoctorReport:
    """Execute preflight checks for SIIG runtime, dependencies, registries, and clean-room isolation."""
    cfg = settings or get_settings()
    checks: list[DoctorCheck] = []

    py_ok = sys.version_info >= (3, 11)
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    checks.append(
        DoctorCheck(
            name="python_version",
            category="runtime",
            status="ok" if py_ok else "fail",
            detail=f"Python {py_ver} ({'supported' if py_ok else 'requires >= 3.11'})",
        )
    )

    in_venv = sys.prefix != sys.base_prefix
    checks.append(
        DoctorCheck(
            name="virtualenv",
            category="runtime",
            status="ok" if in_venv else "warn",
            detail=(
                f"Active virtual environment: {sys.prefix}"
                if in_venv
                else "Running outside a virtual environment (.venv recommended)."
            ),
        )
    )

    for import_name, dist_name in REQUIRED_MODULES:
        try:
            importlib.import_module(import_name)
            try:
                version = importlib.metadata.version(dist_name)
            except importlib.metadata.PackageNotFoundError:
                version = "installed"
            checks.append(
                DoctorCheck(
                    name=f"pkg:{dist_name}",
                    category="dependency",
                    status="ok",
                    detail=f"{dist_name} {version}",
                )
            )
        except Exception as exc:
            checks.append(
                DoctorCheck(
                    name=f"pkg:{dist_name}",
                    category="dependency",
                    status="fail",
                    detail=f"Missing or failed import: {exc}",
                )
            )

    # Verify in-house registries load cleanly
    registry_files = (
        ("india_telecom_prefixes.json", "siig:phone_prefixes"),
        ("email_probes.json", "siig:email_probes"),
        ("phone_probes.json", "siig:phone_probes"),
        ("platform_signatures.json", "siig:platform_signatures"),
    )
    for fname, label in registry_files:
        fpath = DATA_DIR / fname
        try:
            load_declarative_registry(fpath)
            checks.append(
                DoctorCheck(
                    name=label,
                    category="runtime",
                    status="ok",
                    detail=f"Loaded native registry: {fname}",
                )
            )
        except Exception as exc:
            checks.append(
                DoctorCheck(
                    name=label,
                    category="runtime",
                    status="fail",
                    detail=f"Failed loading {fname}: {exc}",
                )
            )

    native_modules = (
        "siig.core.doc_meta",
        "siig.core.pivot",
        "siig.collectors.search_runner",
        "siig.collectors.web_crawler",
        "siig.collectors.github_intel",
        "siig.enrichers.profile_meta",
        "siig.enrichers.dork_search",
    )
    try:
        for mod_name in native_modules:
            importlib.import_module(mod_name)
        checks.append(
            DoctorCheck(
                name="siig:native_pipeline",
                category="runtime",
                status="ok",
                detail=f"All {len(native_modules)} native Stage 1/pivot/Stage 2 modules loaded.",
            )
        )
    except Exception as exc:
        checks.append(
            DoctorCheck(
                name="siig:native_pipeline",
                category="runtime",
                status="fail",
                detail=f"Module import error: {exc}",
            )
        )

    found_excluded: list[str] = []
    for pkg_name, reason in EXCLUDED_THIRD_PARTY_PACKAGES:
        try:
            importlib.metadata.version(pkg_name)
            found_excluded.append(f"{pkg_name} ({reason})")
        except importlib.metadata.PackageNotFoundError:
            continue

    checks.append(
        DoctorCheck(
            name="clean_room_isolation",
            category="compliance",
            status="ok" if not found_excluded else "warn",
            detail=(
                "100% clean-room: no GPL/CC-BY-NC or external phone libraries installed."
                if not found_excluded
                else f"Detected in env (unused by SIIG): {', '.join(found_excluded)}"
            ),
        )
    )

    checks.append(
        DoctorCheck(
            name="templates",
            category="runtime",
            status=(
                "ok"
                if (Path(__file__).resolve().parent / "templates" / "report.html.j2").is_file()
                and (Path(__file__).resolve().parent / "templates" / "index.html.j2").is_file()
                else "fail"
            ),
            detail="Standalone HTML report & web UI Jinja2 templates present.",
        )
    )

    checks.append(_check_writable_dir(cfg.logs_dir, "logs_dir"))
    checks.append(_check_writable_dir(cfg.reports_dir, "reports_dir"))
    checks.append(_check_writable_dir(cfg.monitors_dir, "monitors_dir"))

    try:
        importlib.import_module("playwright")
        pw_ok = True
    except ImportError:
        pw_ok = False
    checks.append(
        DoctorCheck(
            name="playwright_fallback",
            category="optional",
            status="ok" if pw_ok else "warn",
            detail=(
                "Playwright installed for JS-rendered profile fallback."
                if pw_ok
                else "Optional: install `playwright` + set SIIG_ENABLE_PLAYWRIGHT=1 for JS-rendered Stage 2 fallback."
            ),
        )
    )

    optional_keys = (
        ("hibp_api_key", bool(cfg.hibp_api_key or os.getenv("HIBP_API_KEY")), "SIIG_HIBP_API_KEY", "Have I Been Pwned breach checks"),
        ("brave_search_api_key", bool(cfg.brave_search_api_key or os.getenv("BRAVE_SEARCH_API_KEY")), "SIIG_BRAVE_SEARCH_API_KEY", "Indexed web search & Stage 2 snippet dorking"),
        ("google_cse", bool((cfg.google_cse_api_key and cfg.google_cse_cx)), "SIIG_GOOGLE_CSE_API_KEY + SIIG_GOOGLE_CSE_CX", "Google Programmable Search API"),
        ("google_profile", bool((cfg.google_profile_endpoint and (cfg.google_profile_token or cfg.google_research_cookie))), "SIIG_GOOGLE_PROFILE_ENDPOINT + TOKEN/COOKIE", "Stage 2 Google / Workspace public profile connector"),
        ("twilio_lookup", bool((cfg.twilio_account_sid and cfg.twilio_auth_token)), "SIIG_TWILIO_ACCOUNT_SID + SIIG_TWILIO_AUTH_TOKEN", "Live carrier/MNP lookup via Twilio v2"),
        ("numverify_api_key", bool(cfg.numverify_api_key), "SIIG_NUMVERIFY_API_KEY", "Live carrier lookup via Numverify"),
        ("reddit_bearer_token", bool(cfg.reddit_bearer_token), "SIIG_REDDIT_BEARER_TOKEN", "Authenticated Reddit OAuth profile & search lookups"),
        ("youtube_api_key", bool(cfg.youtube_api_key), "SIIG_YOUTUBE_API_KEY", "YouTube Data API v3 channel search"),
        ("github_token", bool(cfg.github_token), "SIIG_GITHUB_TOKEN", "GitHub Code Search & higher commit/user search limits"),
        ("urlscan_api_key", bool(cfg.urlscan_api_key), "SIIG_URLSCAN_API_KEY", "Higher-quota urlscan.io search"),
        ("shodan_api_key", bool(cfg.shodan_api_key), "SIIG_SHODAN_API_KEY", "Shodan Host Search API (InternetDB works free)"),
        ("censys_api", bool((cfg.censys_api_id and cfg.censys_api_secret)), "SIIG_CENSYS_API_ID + SIIG_CENSYS_API_SECRET", "Censys v2 host search"),
        ("data_gov_in_api_key", bool(cfg.data_gov_in_api_key), "SIIG_DATA_GOV_IN_API_KEY", "MCA company master data via data.gov.in"),
        ("gstin_api", bool((cfg.gstin_api_url and cfg.gstin_api_key)), "SIIG_GSTIN_API_URL + SIIG_GSTIN_API_KEY", "Authorized GSP GSTIN lookup (offline checksum always active)"),
    )
    for name, configured, env_hint, purpose in optional_keys:
        checks.append(
            DoctorCheck(
                name=name,
                category="optional",
                status="ok" if configured else "warn",
                detail=f"{purpose} enabled." if configured else f"Optional: set {env_hint} for {purpose.lower()}.",
            )
        )

    ready = all(c.status != "fail" for c in checks)
    return DoctorReport(
        ready=ready,
        python_version=py_ver,
        executable=sys.executable,
        siig_version=__version__,
        checks=checks,
    )
