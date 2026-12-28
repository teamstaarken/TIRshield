"""Workspace configuration and engagement directory management."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from tirinfra.core.security import safe_resolve_child, validate_identifier

PACKAGE_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PACKAGE_ROOT / "data"
PROFILES_DIR = DATA_DIR / "profiles"
BASELINES_DIR = DATA_DIR / "baselines"
INTEL_SEED_DIR = DATA_DIR / "intel_seed"
TEMPLATES_DIR = PACKAGE_ROOT / "reporting" / "templates"
STATIC_DIR = PACKAGE_ROOT / "api" / "static"


@dataclass(frozen=True)
class RuntimePaths:
    home: Path

    @property
    def db_path(self) -> Path:
        return self.home / "tirinfra.db"

    @property
    def intel_dir(self) -> Path:
        return self.home / "intel"

    @property
    def backups_dir(self) -> Path:
        return self.home / "backups"

    @property
    def engagements_dir(self) -> Path:
        return self.home / "engagements"

    @property
    def vault_dir(self) -> Path:
        return self.home / "vault"

    @property
    def logs_dir(self) -> Path:
        return self.home / "logs"

    def ensure_dirs(self) -> None:
        for path in (
            self.home,
            self.intel_dir,
            self.backups_dir,
            self.engagements_dir,
            self.vault_dir,
            self.logs_dir,
        ):
            path.mkdir(parents=True, exist_ok=True)

    def engagement_dir(self, engagement_id: str) -> Path:
        eid = validate_identifier(engagement_id, "engagement_id")
        target = safe_resolve_child(self.engagements_dir, eid)
        for sub in ("snapshots", "evidence", "reports", "exports", "checkpoints"):
            (target / sub).mkdir(parents=True, exist_ok=True)
        return target

    def kill_switch_file(self, engagement_id: str | None = None) -> Path:
        if engagement_id:
            return self.engagement_dir(engagement_id) / "STOP"
        return self.home / "STOP"


def get_runtime_paths(home_override: Path | str | None = None) -> RuntimePaths:
    if home_override is not None:
        base = Path(home_override).expanduser().resolve()
    elif env_home := os.environ.get("TIRINFRA_HOME"):
        base = Path(env_home).expanduser().resolve()
    else:
        base = (Path.cwd() / ".tirinfra").resolve()
    paths = RuntimePaths(home=base)
    paths.ensure_dirs()
    return paths
