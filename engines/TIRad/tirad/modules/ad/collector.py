from __future__ import annotations

"""
TIRad v1.0.0 Read-Only Offline AD Collector Script Helper.
"""

from pathlib import Path

DEFAULT_COLLECTOR_PATH = Path(__file__).resolve().parent.parent.parent.parent / "scripts" / "collect_ad_offline.ps1"


def get_collector_script() -> str:
    return DEFAULT_COLLECTOR_PATH.read_text(encoding="utf-8")
