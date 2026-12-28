"""YAML/JSON configuration loading and platform runtime settings."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from tirllm.core.errors import ConfigurationError


class RuntimeSettings(BaseModel):
    """Global platform settings loaded from defaults or config file."""

    db_path: str = "tirllm.db"
    evidence_dir: str = "evidence_store"
    report_dir: str = "reports"
    log_level: str = "INFO"
    default_timeout_s: float = 15.0
    max_rate_probe_requests: int = Field(default=5, ge=1, le=20)
    default_trials: int = Field(default=2, ge=1, le=5)
    allow_insecure_localhost_http: bool = True


def load_structured_file(path: str | Path) -> dict[str, Any]:
    """Load a YAML or JSON mapping file."""
    file_path = Path(path)
    if not file_path.exists():
        raise ConfigurationError(f"Configuration file not found: {file_path}")
    text = file_path.read_text(encoding="utf-8")
    try:
        if file_path.suffix.lower() == ".json":
            data = json.loads(text)
        else:
            data = yaml.safe_load(text)
    except (yaml.YAMLError, json.JSONDecodeError) as exc:
        raise ConfigurationError(f"Failed to parse {file_path}: {exc}") from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigurationError(f"Expected top-level mapping in {file_path}.")
    return data


def dump_yaml(data: dict[str, Any], path: str | Path) -> Path:
    """Write a dictionary cleanly as YAML."""
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=True), encoding="utf-8")
    return out
