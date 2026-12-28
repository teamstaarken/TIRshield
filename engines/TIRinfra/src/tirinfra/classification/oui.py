"""Offline IEEE OUI vendor lookup table (zero network calls)."""

from __future__ import annotations

import json
import re
from functools import lru_cache

from tirinfra.core.config import DATA_DIR

_HEX_RE = re.compile(r"[^0-9A-F]")


@lru_cache(maxsize=1)
def _load_oui_table() -> dict[str, str]:
    oui_file = DATA_DIR / "oui.json"
    if not oui_file.exists():
        return {}
    raw = json.loads(oui_file.read_text(encoding="utf-8"))
    return {str(k).upper(): str(v) for k, v in raw.items()}


def normalize_mac(mac: str) -> str:
    cleaned = _HEX_RE.sub("", mac.upper())
    if len(cleaned) != 12:
        return mac.strip().upper()
    return ":".join(cleaned[i : i + 2] for i in range(0, 12, 2))


def lookup_vendor(mac: str) -> str:
    """Return manufacturer name from the first 3 octets (OUI) if present offline."""
    if not mac:
        return ""
    cleaned = _HEX_RE.sub("", mac.upper())
    if len(cleaned) < 6:
        return ""
    prefix = f"{cleaned[0:2]}:{cleaned[2:4]}:{cleaned[4:6]}"
    return _load_oui_table().get(prefix, "")
