"""Renderer registry exposing all built-in offline exporters (7 formats incl. ai_json & pdf)."""

from typing import Any

from tirai.reporting.renderers.ai_json_renderer import AIJsonReportExporter
from tirai.reporting.renderers.csv_renderer import CsvReportExporter
from tirai.reporting.renderers.html_renderer import OfflineHtmlReportExporter
from tirai.reporting.renderers.markdown_renderer import MarkdownReportExporter
from tirai.reporting.renderers.pdf_renderer import OfflinePdfReportExporter
from tirai.reporting.renderers.sarif_renderer import SarifReportExporter
from tirai.reporting.tir_bridge.bridge import TIRCommonReportBridge


def build_default_exporters() -> dict[str, Any]:
    """Return all built-in report exporters keyed by format name."""
    exporters: list[Any] = [
        AIJsonReportExporter(),
        TIRCommonReportBridge(),
        OfflineHtmlReportExporter(),
        OfflinePdfReportExporter(),
        SarifReportExporter(),
        CsvReportExporter(),
        MarkdownReportExporter(),
    ]
    return {exp.format_name: exp for exp in exporters}
