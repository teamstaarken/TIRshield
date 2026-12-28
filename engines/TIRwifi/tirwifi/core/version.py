"""Single authoritative release, engine, database, report template, and build metadata."""

from __future__ import annotations

import hashlib
import importlib.metadata
import os
import subprocess
from pathlib import Path

APP_NAME = "TIRwifi"
APP_VERSION = "2.0.0"
PRODUCT_SUBTITLE = "Enterprise Wireless Security Assessment & Penetration Testing Framework"
RELEASE_TYPE = "Enterprise Release"

ENGINE_VERSION = "2.1.0"
REPORT_TEMPLATE_VERSION = "2.1.0"
BUNDLE_SCHEMA_VERSION = "2.0.0"
DB_SCHEMA_VERSION = "2"


def get_installed_app_version() -> str:
    """Return installed distribution version when available, backed by authoritative APP_VERSION."""
    try:
        installed = importlib.metadata.version("tirwifi")
        if installed:
            return installed
    except importlib.metadata.PackageNotFoundError:
        pass
    return APP_VERSION


def get_build_identifier() -> str:
    """Resolve explicit build ID, Git short commit, or deterministic package build digest."""
    env_id = os.environ.get("TIRWIFI_BUILD_ID", "").strip()
    if env_id:
        return env_id

    pkg_root = Path(__file__).resolve().parent.parent.parent
    if (pkg_root / ".git").exists():
        try:
            proc = subprocess.run(
                ["git", "rev-parse", "--short=8", "HEAD"],
                cwd=str(pkg_root),
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return f"git-{proc.stdout.strip()}"
        except (OSError, subprocess.SubprocessError):
            pass

    raw = f"{APP_NAME}|{APP_VERSION}|{ENGINE_VERSION}|{REPORT_TEMPLATE_VERSION}|{DB_SCHEMA_VERSION}"
    return f"rel-{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:8]}"


def get_version_metadata(*, db_schema_version: str | int | None = None) -> dict[str, str]:
    """Return complete synchronized release/engine/schema/template metadata."""
    app_ver = get_installed_app_version()
    return {
        "app_name": APP_NAME,
        "app_version": app_ver,
        "installed_matches_source": str(app_ver == APP_VERSION),
        "release_type": RELEASE_TYPE,
        "product_subtitle": PRODUCT_SUBTITLE,
        "engine_version": ENGINE_VERSION,
        "report_template_version": REPORT_TEMPLATE_VERSION,
        "bundle_schema_version": BUNDLE_SCHEMA_VERSION,
        "db_schema_version": str(db_schema_version if db_schema_version is not None else DB_SCHEMA_VERSION),
        "build_id": get_build_identifier(),
    }
