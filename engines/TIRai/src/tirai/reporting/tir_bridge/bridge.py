"""Staarken / TIR Common Reporting Bridge (tir.report/1.0.0 canonical JSON contract)."""

import json
from pathlib import Path

from tirai.contracts.report import TIRReportPayload


class TIRCommonReportBridge:
    """Exports the canonical `tir.report/1.0.0` envelope for Staarken / TIR ingestion.

    When the internal Staarken / TIR schema specification is supplied, customize
    `transform_for_tir()` without modifying TIRai core, adapters, or renderers.
    """

    format_name = "tir_json"

    def transform_for_tir(self, payload: TIRReportPayload) -> dict:
        return payload.model_dump(mode="json")

    def export(self, payload: TIRReportPayload, destination: Path) -> Path:
        destination.parent.mkdir(parents=True, exist_ok=True)
        body = json.dumps(self.transform_for_tir(payload), indent=2, sort_keys=True) + "\n"
        destination.write_text(body, encoding="utf-8")
        return destination
