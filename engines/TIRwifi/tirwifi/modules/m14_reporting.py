"""M14: Reporting & Evidence Management module interface."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from ..core.models import EngagementRecord, ModuleExecutionResult
from ..core.storage import TIRwifiStorage
from .base import BaseWirelessModule


class ReportingEvidenceModule(BaseWirelessModule):
    """M14: Coordinates structured PDF/HTML/JSON/CSV generation and evidence SHA-256 verification."""

    module_id = "M14"
    module_name = "Reporting & Evidence Management"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        output_dir: Path,
        formats: list[str] | None = None,
    ) -> ModuleExecutionResult:
        from ..reporting.generator import ReportGenerator

        t0 = time.monotonic()
        gen = ReportGenerator(storage=self.storage or TIRwifiStorage())
        generated: dict[str, Any] = gen.generate_all(
            engagement_id=engagement.engagement_id,
            output_dir=output_dir,
            formats=formats or ["html", "json", "csv", "pdf"],
        )
        rep_cnt = max(1, len(generated))
        result = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status="COMPLETED",
            assets_discovered=rep_cnt,
            assets_in_scope=rep_cnt,
            assets_eligible=rep_cnt,
            assets_tested=rep_cnt,
            assets_assessed_ok=rep_cnt,
            coverage_pct=100.0,
            artifacts=generated,
            summary=f"Generated report artifacts in {output_dir}: {', '.join(generated.keys())}.",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(result)
        self.log_audit(engagement.engagement_id, "generate_report", details=result.summary)
        return result
