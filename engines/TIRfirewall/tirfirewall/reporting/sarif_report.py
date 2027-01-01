"""SARIF v2.1.0 exporter for DevSecOps, GitHub Code Scanning, Azure DevOps & DefectDojo interoperability."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from tirfirewall import __product__, __version__
from tirfirewall.core.constants import Severity
from tirfirewall.core.finding import AssetAssessmentResult

_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFORMATIONAL: "note",
}


def export_sarif(results: list[AssetAssessmentResult], output_path: Path) -> Path:
    """Export findings across one or more firewall assets as SARIF v2.1.0 JSON."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    rules_by_id: dict[str, dict[str, Any]] = {}
    sarif_results: list[dict[str, Any]] = []

    for res in results:
        for f in res.findings:
            if f.check_id not in rules_by_id:
                rules_by_id[f.check_id] = {
                    "id": f.check_id,
                    "name": f.check_id.replace("-", "_"),
                    "shortDescription": {"text": f.title},
                    "fullDescription": {"text": f.security_impact},
                    "help": {"text": f.recommendation},
                    "properties": {
                        "tags": ["firewall", "security", f.risk_domain.value],
                        "security-severity": str(f.cvss_score if f.cvss_score is not None else round((f.internal_risk.score if f.internal_risk else 50.0) / 10.0, 1)),
                    },
                }
            sarif_results.append({
                "ruleId": f.check_id,
                "level": _SARIF_LEVEL.get(f.severity, "warning"),
                "message": {"text": f"[{f.asset_hostname}] {f.title}: {f.observation}"},
                "partialFingerprints": {"primaryLocationLineHash": f.fingerprint},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": res.metadata.get("source_filename") or f"{res.hostname}.conf"},
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [
                            {"name": f.target or f.finding_id, "kind": "firewall-policy"}
                        ],
                    }
                ],
                "properties": {
                    "finding_id": f.finding_id,
                    "severity": f.severity.value,
                    "cwe": f.cwe,
                    "cve": f.cve,
                    "asset": f.asset_hostname,
                },
            })

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": __product__,
                        "version": __version__,
                        "informationUri": "https://staarkeninfosec.example/tirfirewall",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    output_path.write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")
    return output_path
