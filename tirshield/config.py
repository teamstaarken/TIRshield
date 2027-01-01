"""Cross-platform, environment-driven configuration for TIRshield."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _default_workspace_root() -> Path:
    env_root = os.environ.get("TIRSHIELD_WORKSPACE_ROOT")
    if env_root:
        return Path(env_root).expanduser().resolve()
    return Path(__file__).resolve().parent.parent


def _default_data_dir(workspace_root: Path) -> Path:
    env_data = os.environ.get("TIRSHIELD_DATA_DIR")
    if env_data:
        return Path(env_data).expanduser().resolve()
    return workspace_root / "tirshield_data"


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class EnginePathConfig:
    """Path, interpreter, and service configuration for one backend engine."""

    engine_id: str
    folder_name: str
    display_name: str
    python_override: str | None = None
    exe_override: str | None = None
    service_url: str | None = None
    api_key: str | None = None

    def engine_dir(self, workspace_root: Path) -> Path:
        env_key = f"TIRSHIELD_{self.engine_id.upper()}_DIR"
        override = os.environ.get(env_key)
        if override:
            return Path(override).expanduser().resolve()
        return (workspace_root / self.folder_name).resolve()


DEFAULT_ENGINE_FOLDERS: dict[str, tuple[str, str]] = {
    "tir": ("TIR", "TIR (Android APK)"),
    "tirweb": ("TIRweb", "TIRweb (Web & API / GraphQL)"),
    "tir_ios": ("TIRiOS", "TIRiOS (iOS IPA)"),
    "tirwifi": ("TIRwifi", "TIRwifi (Wi-Fi & Bluetooth)"),
    "tirtcp": ("TIRtcp", "TIRtcp (Thick Client)"),
    "tirinfra": ("TIRinfra", "TIRinfra (Infrastructure Posture)"),
    "tirfirewall": ("TIRfirewall", "TIRfirewall (Multi-Vendor Firewall Audit)"),
    "tirad": ("TIRad", "TIRad (Active Directory & Internal Net)"),
    "tirllm": ("TIRllm", "TIRllm (LLM Security)"),
    "tirai": ("TIRai", "TIRai (AI Security Orchestrator)"),
    "tirdb": ("TIRdb", "TIRdb (Database)"),
    "tircloud": ("TIRcloud", "TIRcloud (Cloud Posture)"),
    "tirscr": ("TIRscr", "TIRscr (Source Code Review)"),
    "staarken_ai": ("staarken-ai", "staarken-ai (AAI Orchestrator)"),
    "siig": ("SIIG", "SIIG (OSINT / Recon)"),
}


@dataclass
class Settings:
    """Central runtime settings for TIRshield."""

    workspace_root: Path = field(default_factory=_default_workspace_root)
    data_dir: Path | None = None
    host: str = field(default_factory=lambda: os.environ.get("TIRSHIELD_HOST", "127.0.0.1"))
    port: int = field(default_factory=lambda: int(os.environ.get("TIRSHIELD_PORT", "8800")))
    offline_default: bool = field(
        default_factory=lambda: _parse_bool(os.environ.get("TIRSHIELD_OFFLINE_DEFAULT"), True)
    )
    max_concurrency: int = field(
        default_factory=lambda: max(1, int(os.environ.get("TIRSHIELD_MAX_CONCURRENCY", "4")))
    )
    job_timeout_seconds: int = field(
        default_factory=lambda: max(15, int(os.environ.get("TIRSHIELD_JOB_TIMEOUT", "600")))
    )
    max_upload_mb: int = field(
        default_factory=lambda: max(1, int(os.environ.get("TIRSHIELD_MAX_UPLOAD_MB", "250")))
    )
    max_extract_mb: int = field(
        default_factory=lambda: max(10, int(os.environ.get("TIRSHIELD_MAX_EXTRACT_MB", "500")))
    )
    ollama_url: str = field(
        default_factory=lambda: os.environ.get("OLLAMA_HOST", os.environ.get("TIRSHIELD_OLLAMA_URL", "http://127.0.0.1:11434")).rstrip("/")
    )
    ollama_model: str = field(
        default_factory=lambda: os.environ.get("TIRSHIELD_OLLAMA_MODEL", "llama3:8b")
    )
    staarken_ai_url: str = field(
        default_factory=lambda: os.environ.get("TIRSHIELD_STAARKEN_AI_URL", "http://127.0.0.1:8000").rstrip("/")
    )
    tircloud_url: str = field(
        default_factory=lambda: os.environ.get("TIRSHIELD_TIRCLOUD_URL", "http://127.0.0.1:8010").rstrip("/")
    )
    tircloud_api_key: str = field(
        default_factory=lambda: os.environ.get("TIRSHIELD_TIRCLOUD_API_KEY", "")
    )
    macos_worker_url: str = field(
        default_factory=lambda: os.environ.get("TIRSHIELD_MACOS_WORKER_URL", "").rstrip("/")
    )
    macos_worker_token: str = field(
        default_factory=lambda: os.environ.get("TIRSHIELD_MACOS_WORKER_TOKEN", "")
    )
    worker_auth_token: str = field(
        default_factory=lambda: os.environ.get("TIRSHIELD_WORKER_TOKEN", "")
    )

    def __post_init__(self) -> None:
        self.workspace_root = Path(self.workspace_root).expanduser().resolve()
        if self.data_dir is None:
            self.data_dir = _default_data_dir(self.workspace_root)
        else:
            self.data_dir = Path(self.data_dir).expanduser().resolve()

    @property
    def db_path(self) -> Path:
        assert self.data_dir is not None
        return self.data_dir / "tirshield.db"

    @property
    def engagements_dir(self) -> Path:
        assert self.data_dir is not None
        return self.data_dir / "engagements"

    @property
    def audit_log_path(self) -> Path:
        assert self.data_dir is not None
        return self.data_dir / "audit.jsonl"

    @property
    def reports_dir(self) -> Path:
        assert self.data_dir is not None
        return self.data_dir / "reports"

    def ensure_dirs(self) -> None:
        assert self.data_dir is not None
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.engagements_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def engine_config(self, engine_id: str) -> EnginePathConfig:
        folder, display = DEFAULT_ENGINE_FOLDERS[engine_id]
        prefix = f"TIRSHIELD_{engine_id.upper()}"
        service_url = None
        api_key = None
        if engine_id == "staarken_ai":
            service_url = self.staarken_ai_url
        elif engine_id == "tircloud":
            service_url = self.tircloud_url
            api_key = self.tircloud_api_key or None
        elif engine_id == "tir_ios" and self.macos_worker_url:
            service_url = self.macos_worker_url
            api_key = self.macos_worker_token or None
        return EnginePathConfig(
            engine_id=engine_id,
            folder_name=folder,
            display_name=display,
            python_override=os.environ.get(f"{prefix}_PYTHON") or None,
            exe_override=os.environ.get(f"{prefix}_EXE") or None,
            service_url=service_url,
            api_key=api_key,
        )
