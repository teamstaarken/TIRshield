"""Machine-readable exporters (SARIF v2.1.0, CSV, JSON) and CI/CD quality gate evaluation."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

from . import __version__

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
SARIF_LEVEL_MAP = {
    "Critical": "error",
    "High": "error",
    "Medium": "warning",
    "Low": "note",
    "Info": "note",
}


def should_fail_gate(results: list[Any], fail_on: str) -> bool:
    """Return True if any confirmed/failing finding meets or exceeds the configured severity threshold."""
    threshold_key = fail_on.strip().lower()
    if threshold_key in {"none", "off", ""}:
        return False
    threshold = SEVERITY_RANK.get(threshold_key, 3)

    for res in results:
        findings = getattr(res, "findings", None) if not isinstance(res, dict) else res.get("findings")
        status = getattr(res, "status", None) if not isinstance(res, dict) else res.get("status")
        if findings:
            for f in findings:
                sev = f.severity if not isinstance(f, dict) else f.get("severity", "Info")
                if SEVERITY_RANK.get(str(sev).lower(), 0) >= threshold:
                    return True
        elif status == "FAIL":
            sev = getattr(res, "severity", "Info") if not isinstance(res, dict) else res.get("severity", "Info")
            if SEVERITY_RANK.get(str(sev).lower(), 0) >= threshold:
                return True
    return False


def export_json(payload: dict[str, Any], output_path: Path) -> Path:
    """Write formatted JSON assessment payload."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return output_path


def export_csv(payload: dict[str, Any], output_path: Path) -> Path:
    """Export atomic findings to a CSV spreadsheet for analyst triage and tracking."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "check_id",
        "module_id",
        "rule_id",
        "title",
        "severity",
        "confidence",
        "finding_type",
        "endpoint",
        "method",
        "role",
        "cwe",
        "cve",
        "owasp_api",
        "evidence",
        "remediation",
    ]
    with output_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for res in payload.get("results", []):
            for f in res.get("findings") or []:
                writer.writerow(
                    {
                        "check_id": res.get("check_id", ""),
                        "module_id": res.get("module_id", ""),
                        "rule_id": f.get("rule_id", ""),
                        "title": f.get("title", ""),
                        "severity": f.get("severity", ""),
                        "confidence": f.get("confidence", ""),
                        "finding_type": f.get("finding_type", "VULNERABILITY"),
                        "endpoint": f.get("endpoint") or payload.get("target", ""),
                        "method": f.get("method") or "",
                        "role": f.get("role") or "",
                        "cwe": f.get("cwe") or "",
                        "cve": f.get("cve") or "",
                        "owasp_api": f.get("owasp_api") or "",
                        "evidence": f.get("evidence", ""),
                        "remediation": f.get("remediation", ""),
                    }
                )
    return output_path


def export_sarif(payload: dict[str, Any], output_path: Path) -> Path:
    """Export findings in SARIF v2.1.0 format for GitHub Code Scanning, GitLab, and Azure DevOps."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    rules_index: dict[str, dict[str, Any]] = {}
    sarif_results: list[dict[str, Any]] = []
    target_uri = str(payload.get("target", "https://target.invalid"))

    for res in payload.get("results", []):
        for f in res.get("findings") or []:
            rule_id = str(f.get("rule_id") or res.get("check_id", "TIRWEB-RULE"))
            if rule_id not in rules_index:
                tags = ["security"]
                if f.get("cwe"):
                    tags.append(str(f["cwe"]))
                if f.get("owasp_api"):
                    tags.append(str(f["owasp_api"]))
                rules_index[rule_id] = {
                    "id": rule_id,
                    "name": str(f.get("title", rule_id))[:120],
                    "shortDescription": {"text": str(f.get("title", rule_id))},
                    "help": {"text": str(f.get("remediation", ""))},
                    "properties": {
                        "tags": tags,
                        "security-severity": _severity_score(str(f.get("severity", "Medium"))),
                    },
                }

            ep_loc = str(f.get("endpoint") or target_uri)
            sarif_results.append(
                {
                    "ruleId": rule_id,
                    "level": SARIF_LEVEL_MAP.get(str(f.get("severity", "Medium")), "warning"),
                    "message": {
                        "text": f"{f.get('title', '')}: {f.get('evidence', '')}",
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": ep_loc},
                            }
                        }
                    ],
                    "properties": {
                        "check_id": res.get("check_id"),
                        "severity": f.get("severity"),
                        "confidence": f.get("confidence", "CONFIRMED"),
                        "finding_type": f.get("finding_type", "VULNERABILITY"),
                        "method": f.get("method"),
                        "role": f.get("role"),
                    },
                }
            )

    sarif_doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "TIRweb",
                        "version": __version__,
                        "informationUri": "https://tirweb.internal",
                        "rules": list(rules_index.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    output_path.write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")
    return output_path


def _severity_score(severity: str) -> str:
    return {
        "Critical": "9.5",
        "High": "7.5",
        "Medium": "5.0",
        "Low": "3.0",
        "Info": "1.0",
    }.get(severity, "5.0")
