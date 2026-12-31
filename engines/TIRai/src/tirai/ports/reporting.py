"""Reporting exporter port protocol."""

from pathlib import Path
from typing import Protocol

from tirai.contracts.report import TIRReportPayload


class ReportExporter(Protocol):
    """Renders or transmits a frozen TIRReportPayload snapshot."""

    format_name: str

    def export(self, payload: TIRReportPayload, destination: Path) -> Path: ...
