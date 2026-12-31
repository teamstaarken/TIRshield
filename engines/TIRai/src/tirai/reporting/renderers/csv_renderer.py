"""Spreadsheet-safe CSV finding register renderer (guards against CSV formula injection)."""

import csv
from pathlib import Path

from tirai.contracts.report import TIRReportPayload

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _safe_cell(value: object) -> str:
    text = str(value)
    if text and text[0] in _FORMULA_PREFIXES:
        return "'" + text
    return text


class CsvReportExporter:
    """Exports canonical findings to CSV with formula-injection neutralization."""

    format_name = "csv"

    def export(self, payload: TIRReportPayload, destination: Path) -> Path:
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open("w", encoding="utf-8", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(
                [
                    "finding_id",
                    "title",
                    "canonical_category",
                    "epistemic_stage",
                    "auto_verification_state",
                    "human_review_state",
                    "risk_rating",
                    "risk_score",
                    "intrinsic_severity",
                    "confidence_score",
                    "engines_corroborating",
                    "linked_detections",
                    "owasp_llm",
                    "remediation",
                ]
            )
            for f in payload.findings:
                writer.writerow(
                    [
                        _safe_cell(f.finding_id),
                        _safe_cell(f.title),
                        _safe_cell(f.category.canonical_id),
                        _safe_cell(f.status.epistemic_stage),
                        _safe_cell(f.status.auto_verification.state),
                        _safe_cell(f.status.human_review.state),
                        _safe_cell(f.risk.rating),
                        f.risk.overall_score,
                        _safe_cell(f.risk.intrinsic_severity),
                        f.risk.confidence_score,
                        _safe_cell(",".join(f.correlation.engines_corroborating)),
                        f.correlation.linked_detection_count,
                        _safe_cell(",".join(f.category.owasp_llm)),
                        _safe_cell(f.remediation.summary if f.remediation else ""),
                    ]
                )
        return destination
