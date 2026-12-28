"""Centralized path and runtime configuration for SIIG."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from siig import __version__

BASE_DIR: Path = Path(__file__).resolve().parent.parent


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    return value if value > 0 else default


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value > 0 else default


@dataclass(slots=True)
class SIIGSettings:
    """Runtime settings for SIIG (overrideable via environment variables)."""

    base_dir: Path = field(default_factory=lambda: BASE_DIR)
    logs_dir: Path = field(
        default_factory=lambda: Path(os.getenv("SIIG_LOG_DIR", str(BASE_DIR / "logs")))
    )
    reports_dir: Path = field(
        default_factory=lambda: Path(os.getenv("SIIG_REPORT_DIR", str(BASE_DIR / "reports")))
    )
    monitors_dir: Path = field(
        default_factory=lambda: Path(os.getenv("SIIG_MONITOR_DIR", str(BASE_DIR / "monitors")))
    )
    default_region: str = field(
        default_factory=lambda: os.getenv("SIIG_DEFAULT_REGION", "IN").strip().upper() or "IN"
    )
    http_timeout: float = field(default_factory=lambda: _env_float("SIIG_HTTP_TIMEOUT", 12.0))
    pivot_http_timeout: float = field(
        default_factory=lambda: _env_float("SIIG_PIVOT_HTTP_TIMEOUT", 6.0)
    )
    reddit_http_timeout: float = field(
        default_factory=lambda: _env_float("SIIG_REDDIT_HTTP_TIMEOUT", 4.0)
    )
    adapter_timeout: float = field(
        default_factory=lambda: _env_float("SIIG_ADAPTER_TIMEOUT", 30.0)
    )
    dns_timeout: float = field(default_factory=lambda: _env_float("SIIG_DNS_TIMEOUT", 5.0))
    max_concurrency: int = field(default_factory=lambda: _env_int("SIIG_MAX_CONCURRENCY", 8))
    dns_bruteforce_max: int = field(
        default_factory=lambda: _env_int("SIIG_DNS_BRUTEFORCE_MAX", 24)
    )
    lookalike_max: int = field(default_factory=lambda: _env_int("SIIG_LOOKALIKE_MAX", 20))
    max_pivot_hops: int = field(default_factory=lambda: _env_int("SIIG_MAX_PIVOT_HOPS", 2))
    user_agent: str = field(
        default_factory=lambda: os.getenv(
            "SIIG_USER_AGENT",
            f"SIIG/{__version__} (+https://staarken.local; public-data-research)",
        )
    )
    hibp_api_key: str | None = field(
        default_factory=lambda: os.getenv("SIIG_HIBP_API_KEY") or os.getenv("HIBP_API_KEY") or None
    )
    brave_search_api_key: str | None = field(
        default_factory=lambda: (
            os.getenv("SIIG_BRAVE_SEARCH_API_KEY") or os.getenv("BRAVE_SEARCH_API_KEY") or None
        )
    )
    google_cse_api_key: str | None = field(
        default_factory=lambda: (
            os.getenv("SIIG_GOOGLE_CSE_API_KEY") or os.getenv("GOOGLE_CSE_API_KEY") or None
        )
    )
    google_cse_cx: str | None = field(
        default_factory=lambda: (
            os.getenv("SIIG_GOOGLE_CSE_CX") or os.getenv("GOOGLE_CSE_CX") or None
        )
    )
    twilio_account_sid: str | None = field(
        default_factory=lambda: (
            os.getenv("SIIG_TWILIO_ACCOUNT_SID") or os.getenv("TWILIO_ACCOUNT_SID") or None
        )
    )
    twilio_auth_token: str | None = field(
        default_factory=lambda: (
            os.getenv("SIIG_TWILIO_AUTH_TOKEN") or os.getenv("TWILIO_AUTH_TOKEN") or None
        )
    )
    numverify_api_key: str | None = field(
        default_factory=lambda: (
            os.getenv("SIIG_NUMVERIFY_API_KEY") or os.getenv("NUMVERIFY_API_KEY") or None
        )
    )
    reddit_bearer_token: str | None = field(
        default_factory=lambda: (
            os.getenv("SIIG_REDDIT_BEARER_TOKEN") or os.getenv("REDDIT_BEARER_TOKEN") or None
        )
    )
    youtube_api_key: str | None = field(
        default_factory=lambda: (
            os.getenv("SIIG_YOUTUBE_API_KEY") or os.getenv("YOUTUBE_API_KEY") or None
        )
    )
    github_token: str | None = field(
        default_factory=lambda: (
            os.getenv("SIIG_GITHUB_TOKEN") or os.getenv("GITHUB_TOKEN") or None
        )
    )
    stackexchange_key: str | None = field(
        default_factory=lambda: (
            os.getenv("SIIG_STACKEXCHANGE_KEY") or os.getenv("STACKEXCHANGE_KEY") or None
        )
    )
    urlscan_api_key: str | None = field(
        default_factory=lambda: (
            os.getenv("SIIG_URLSCAN_API_KEY") or os.getenv("URLSCAN_API_KEY") or None
        )
    )
    shodan_api_key: str | None = field(
        default_factory=lambda: (
            os.getenv("SIIG_SHODAN_API_KEY") or os.getenv("SHODAN_API_KEY") or None
        )
    )
    censys_api_id: str | None = field(
        default_factory=lambda: (
            os.getenv("SIIG_CENSYS_API_ID") or os.getenv("CENSYS_API_ID") or None
        )
    )
    censys_api_secret: str | None = field(
        default_factory=lambda: (
            os.getenv("SIIG_CENSYS_API_SECRET") or os.getenv("CENSYS_API_SECRET") or None
        )
    )
    data_gov_in_api_key: str | None = field(
        default_factory=lambda: (
            os.getenv("SIIG_DATA_GOV_IN_API_KEY") or os.getenv("DATA_GOV_IN_API_KEY") or None
        )
    )
    mca_resource_id: str = field(
        default_factory=lambda: (
            os.getenv("SIIG_MCA_RESOURCE_ID", "4dbe5667-7b6b-41d7-82af-211562424d9a").strip()
        )
    )
    gstin_api_url: str | None = field(
        default_factory=lambda: os.getenv("SIIG_GSTIN_API_URL") or None
    )
    gstin_api_key: str | None = field(
        default_factory=lambda: os.getenv("SIIG_GSTIN_API_KEY") or None
    )
    rss_feeds: list[str] = field(
        default_factory=lambda: [
            u.strip()
            for u in os.getenv(
                "SIIG_RSS_FEEDS",
                "https://feeds.feedburner.com/TheHackersNews,https://www.bleepingcomputer.com/feed/",
            ).split(",")
            if u.strip()
        ]
    )
    google_profile_endpoint: str | None = field(
        default_factory=lambda: os.getenv("SIIG_GOOGLE_PROFILE_ENDPOINT") or None
    )
    google_profile_token: str | None = field(
        default_factory=lambda: os.getenv("SIIG_GOOGLE_PROFILE_TOKEN") or None
    )
    google_research_cookie: str | None = field(
        default_factory=lambda: os.getenv("SIIG_GOOGLE_RESEARCH_COOKIE") or None
    )
    email_probes_path: Path | None = field(
        default_factory=lambda: Path(p) if (p := os.getenv("SIIG_EMAIL_PROBES_PATH")) else None
    )
    phone_probes_path: Path | None = field(
        default_factory=lambda: Path(p) if (p := os.getenv("SIIG_PHONE_PROBES_PATH")) else None
    )
    platform_signatures_path: Path | None = field(
        default_factory=lambda: (
            Path(p) if (p := os.getenv("SIIG_PLATFORM_SIGNATURES_PATH")) else None
        )
    )
    enable_playwright_fallback: bool = field(
        default_factory=lambda: os.getenv("SIIG_ENABLE_PLAYWRIGHT", "0").strip().lower()
        in {"1", "true", "yes"}
    )
    alert_webhook_url: str | None = field(
        default_factory=lambda: os.getenv("SIIG_ALERT_WEBHOOK_URL") or None
    )
    max_cached_scans: int = 100

    @property
    def audit_log_path(self) -> Path:
        return self.logs_dir / "siig_audit.jsonl"

    @property
    def monitors_file_path(self) -> Path:
        return self.monitors_dir / "monitors.json"

    @property
    def monitor_history_dir(self) -> Path:
        return self.monitors_dir / "history"


def get_settings() -> SIIGSettings:
    """Return a fresh settings snapshot reading current environment variables."""
    return SIIGSettings()
