"""CycloneDX v1.5 JSON SBOM Generator for TIRwifi deployments and audits."""

from __future__ import annotations

import importlib.metadata
import json
import uuid
from pathlib import Path
from typing import Any

from .. import __version__
from ..core.models import utc_now_iso


def generate_cyclonedx_sbom(output_path: Path) -> Path:
    """Generate a CycloneDX 1.5 JSON Software Bill of Materials for TIRwifi and installed packages."""
    components: list[dict[str, Any]] = []
    def _dist_name(dist: importlib.metadata.Distribution) -> str:
        return str(getattr(dist, "name", "") or "")

    for dist in sorted(importlib.metadata.distributions(), key=lambda d: _dist_name(d).lower()):
        name = _dist_name(dist)
        ver = dist.version or "0.0.0"
        if not name:
            continue
        components.append(
            {
                "type": "library",
                "name": name,
                "version": ver,
                "purl": f"pkg:pypi/{name.lower()}@{ver}",
            }
        )

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": utc_now_iso(),
            "component": {
                "type": "application",
                "name": "tirwifi",
                "version": __version__,
                "description": "Staarken / TIRwifi Wireless Security Assessment & Penetration Testing Framework",
            },
        },
        "components": components,
    }
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(sbom, indent=2), encoding="utf-8")
    return out
