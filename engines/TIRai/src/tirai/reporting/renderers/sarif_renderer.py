"""SARIF 2.1.0 exporter for CI/CD and security dashboard interoperability."""

import json
from pathlib import Path
from typing import Any

from tirai.contracts.report import TIRReportPayload

_RATING_TO_SARIF_LEVEL: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "none",
}


class SarifReportExporter:
    """Renders frozen TIRReportPayload into valid SARIF 2.1.0 JSON."""

    format_name = "sarif"

    def to_sarif_dict(self, payload: TIRReportPayload) -> dict[str, Any]:
        rules_by_id: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []

        for f in payload.findings:
            rule_id = f.category.canonical_id
            if rule_id not in rules_by_id:
                rules_by_id[rule_id] = {
                    "id": rule_id,
                    "shortDescription": {"text": rule_id.replace("_", " ").title()},
                    "fullDescription": {
                        "text": f.remediation.summary if f.remediation else f.title
                    },
                    "properties": {
                        "owasp_llm": f.category.owasp_llm,
                        "mitre_atlas": f.category.mitre_atlas,
                    },
                }
            level = _RATING_TO_SARIF_LEVEL.get(str(f.risk.rating), "warning")
            locator = f.evidence_refs[0].locator if f.evidence_refs else f.target_id
            results.append(
                {
                    "ruleId": rule_id,
                    "level": level,
                    "message": {"text": f"{f.title} [stage={f.status.epistemic_stage}]"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": locator or f.target_id}
                            }
                        }
                    ],
                    "properties": {
                        "finding_id": f.finding_id,
                        "epistemic_stage": str(f.status.epistemic_stage),
                        "auto_verification_state": str(f.status.auto_verification.state),
                        "human_review_state": str(f.status.human_review.state),
                        "risk_rating": str(f.risk.rating),
                        "risk_score": f.risk.overall_score,
                        "confidence_score": f.risk.confidence_score,
                        "engines_corroborating": f.correlation.engines_corroborating,
                    },
                }
            )

        return {
            "version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "TIRai",
                            "version": payload.provenance.tirai_version,
                            "rules": list(rules_by_id.values()),
                        }
                    },
                    "results": results,
                    "properties": {
                        "report_id": payload.report_id,
                        "engagement_code": payload.engagement.get("code"),
                        "schema_version": payload.schema_version,
                    },
                }
            ],
        }

    def export(self, payload: TIRReportPayload, destination: Path) -> Path:
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(
            json.dumps(self.to_sarif_dict(payload), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        return destination
