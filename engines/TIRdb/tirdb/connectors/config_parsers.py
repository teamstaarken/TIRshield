"""White-box database configuration file parsers (my.cnf, postgresql.conf, pg_hba.conf, mongod.conf, sqlnet.ora, mssql.conf)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml


def parse_ini_style_config(path: Path) -> dict[str, str]:
    """Parse INI/key=value configs (my.cnf, mssql.conf, postgresql.conf)."""
    values: dict[str, str] = {}
    if not path.exists() or not path.is_file():
        return values
    section = ""
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";", "--")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
            continue
        # Strip inline comment unless quoted
        if "=" in line:
            k, v = line.split("=", 1)
            k_clean = k.strip().lower().replace("-", "_")
            v_clean = v.split("#", 1)[0].strip().strip("\"'")
            values[k_clean] = v_clean
            if section:
                values[f"{section}.{k_clean}"] = v_clean
        else:
            # Flag-only setting like skip-grant-tables
            flag = line.lower().replace("-", "_")
            values[flag] = "ON"
    return values


def parse_pg_hba_conf(path: Path) -> list[dict[str, str]]:
    """Parse PostgreSQL pg_hba.conf authentication rules."""
    rules: list[dict[str, str]] = []
    if not path.exists() or not path.is_file():
        return rules
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        conn_type = parts[0]
        if conn_type == "local":
            rules.append(
                {
                    "type": conn_type,
                    "database": parts[1],
                    "user": parts[2],
                    "address": "local",
                    "method": parts[3],
                }
            )
        elif len(parts) >= 5:
            rules.append(
                {
                    "type": conn_type,
                    "database": parts[1],
                    "user": parts[2],
                    "address": parts[3],
                    "method": parts[4],
                }
            )
    return rules


def parse_oracle_ora_config(path: Path) -> dict[str, str]:
    """Parse Oracle sqlnet.ora / listener.ora directives."""
    settings: dict[str, str] = {}
    if not path.exists() or not path.is_file():
        return settings
    text = path.read_text(encoding="utf-8", errors="replace")
    for match in re.finditer(r"^\s*([A-Za-z0-9_.]+)\s*=\s*(.+?)\s*$", text, re.MULTILINE):
        key = match.group(1).strip().upper()
        val = match.group(2).strip().strip("()\"'")
        settings[key] = val
    return settings


def parse_yaml_or_json_config(path: Path) -> dict[str, Any]:
    if not path.exists() or not path.is_file():
        return {}
    try:
        loaded = yaml.safe_load(path.read_text(encoding="utf-8", errors="replace"))
        return loaded if isinstance(loaded, dict) else {}
    except Exception:
        return {}
