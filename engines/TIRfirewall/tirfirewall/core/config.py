"""Application configuration and runtime limits."""

from __future__ import annotations

import os
from pathlib import Path

from pydantic import BaseModel, Field


class SecurityLimits(BaseModel):
    """Hard defensive bounds enforced when processing untrusted inputs."""

    max_config_bytes: int = 50 * 1024 * 1024  # 50 MiB
    max_yaml_bytes: int = 20 * 1024 * 1024  # 20 MiB
    max_yaml_depth: int = 40
    max_yaml_aliases: int = 500
    max_archive_files: int = 200
    max_archive_uncompressed_bytes: int = 100 * 1024 * 1024  # 100 MiB
    max_archive_compression_ratio: float = 25.0
    max_line_length: int = 100_000
    max_object_group_depth: int = 32
    max_expanded_objects: int = 50_000
    max_attack_path_depth: int = 6
    max_attack_paths: int = 200
    max_http_response_bytes: int = 25 * 1024 * 1024
    http_timeout_seconds: float = 20.0


class BrandingConfig(BaseModel):
    """Report branding configuration (Staarken Infosec defaults + client overrides)."""

    provider_name: str = "Staarken Infosec"
    ecosystem_name: str = "TIR Security Assessment Ecosystem"
    product_name: str = "TIRfirewall"
    product_version: str = "1.0.0"
    client_name: str = "Client Organization"
    classification: str = "CONFIDENTIAL"
    primary_color_hex: str = "#0F2B46"
    accent_color_hex: str = "#C84B31"


class AppConfig(BaseModel):
    """Global platform configuration."""

    workspace_dir: Path = Field(
        default_factory=lambda: Path(os.environ.get("TIRFIREWALL_HOME", ".tirfirewall"))
    )
    vault_key_env: str = "TIRFIREWALL_VAULT_KEY"
    offline_only: bool = True
    limits: SecurityLimits = Field(default_factory=SecurityLimits)
    branding: BrandingConfig = Field(default_factory=BrandingConfig)

    @property
    def db_path(self) -> Path:
        return self.workspace_dir / "tirfirewall.db"

    @property
    def intel_db_path(self) -> Path:
        return self.workspace_dir / "intelligence.db"

    @property
    def vault_dir(self) -> Path:
        return self.workspace_dir / "vault"

    @property
    def evidence_dir(self) -> Path:
        return self.workspace_dir / "evidence"

    @property
    def reports_dir(self) -> Path:
        return self.workspace_dir / "reports"

    def ensure_dirs(self) -> None:
        for path in (self.workspace_dir, self.vault_dir, self.evidence_dir, self.reports_dir):
            path.mkdir(parents=True, exist_ok=True)
            if os.name == "posix" and path == self.vault_dir:
                os.chmod(path, 0o700)
