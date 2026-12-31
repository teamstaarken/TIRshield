"""Canonical AI-native JSON report exporter (tirai.ai_report/1.0.0)."""

import json
from pathlib import Path

from tirai.contracts.ai_report import TIRaiAIReport


class AIJsonReportExporter:
    """Exports the full AI-native TIRaiAIReport schema (tirai.ai_report/1.0.0)."""

    format_name = "ai_json"

    def export_ai(self, report: TIRaiAIReport, destination: Path) -> Path:
        destination.parent.mkdir(parents=True, exist_ok=True)
        body = json.dumps(report.model_dump(mode="json"), indent=2, sort_keys=True) + "\n"
        destination.write_text(body, encoding="utf-8")
        return destination
