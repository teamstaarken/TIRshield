"""M40: Advanced RADIUS & NAC Assessment Module (unifying M27 RADIUS/AAA & M18 NAC policy checks)."""

from __future__ import annotations

import time
from typing import Any

from ..core.lifecycle import FindingLifecycleEngine
from ..core.models import (
    DetectionMethod,
    EngagementRecord,
    EvidenceLevel,
    ModuleExecutionResult,
    ModuleExecutionStatus,
)
from .base import BaseWirelessModule
from .m18_nac_assessment import NACAssessmentModule
from .m27_radius_auth import RADIUSAuthInfrastructureModule


class AdvancedRADIUSNACModule(BaseWirelessModule):
    """M40: Unified RADIUS inventory, EAP/cert validation, MAB, dynamic VLAN, quarantine, HA & RadSec audit."""

    module_id = "M40"
    module_name = "Advanced RADIUS & NAC Assessment"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        controller_snapshot: dict[str, Any] | None = None,
        radius_data: dict[str, Any] | None = None,
        nac_data: dict[str, Any] | None = None,
        active_confirmed: bool = False,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        m27 = RADIUSAuthInfrastructureModule(self.storage, self.compliance).run(
            engagement, radius_config=radius_data, controller_snapshot=controller_snapshot
        )
        m18 = NACAssessmentModule(self.storage, self.compliance).run(
            engagement,
            nac_data=nac_data,
            controller_snapshot=controller_snapshot,
            active_confirmed=active_confirmed,
        )

        merged = FindingLifecycleEngine.deduplicate_and_assign_ids(
            list(m27.findings) + list(m18.findings)
        )
        for f in merged:
            f.module_id = self.module_id

        scope_total = (m27.assets_in_scope or 0) + (m18.assets_in_scope if m18.status != ModuleExecutionStatus.NOT_TESTED else 0)
        tested_total = (m27.assets_tested or 0) + (m18.assets_tested or 0)
        missing = list(dict.fromkeys(list(m27.missing_inputs) + list(m18.missing_inputs)))

        if tested_total == 0:
            status = ModuleExecutionStatus.NOT_TESTED
            final_scope = max(1, m27.assets_in_scope + m18.assets_in_scope)
            if not missing:
                missing = ["RADIUS server/AAA export and NAC policy snapshot"]
        elif m27.assets_tested > 0 and m18.assets_tested > 0:
            status = ModuleExecutionStatus.COMPLETED
            final_scope = scope_total
        else:
            status = ModuleExecutionStatus.PARTIAL
            final_scope = max(tested_total, m27.assets_in_scope + m18.assets_in_scope)

        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="radius_nac_unified_audit",
            title="M40 Unified Advanced RADIUS & NAC Posture",
            content={
                "radius_assets_tested": m27.assets_tested,
                "nac_assets_tested": m18.assets_tested,
                "unified_findings": len(merged),
            },
            detection_method=DetectionMethod.CONFIG_INSPECTION,
            evidence_level=EvidenceLevel.E2,
            filename_hint="m40_radius_nac.json",
        )
        res = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status=status,
            assets_discovered=final_scope,
            assets_in_scope=final_scope,
            assets_eligible=tested_total,
            assets_tested=tested_total,
            assets_assessed_ok=tested_total,
            assets_skipped=max(0, final_scope - tested_total),
            coverage_pct=round((tested_total / max(1, final_scope)) * 100.0, 1) if final_scope else 0.0,
            missing_inputs=missing,
            detection_tiers_used=[DetectionMethod.CONFIG_INSPECTION],
            findings=merged,
            evidence_items=[ev],
            artifacts={"m27_status": str(m27.status), "m18_status": str(m18.status)},
            summary=f"Unified RADIUS/NAC assessment tested {tested_total}/{final_scope} control asset(s); raised {len(merged)} finding(s).",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(res)
        self.log_audit(engagement.engagement_id, "radius_nac_assess", details=res.summary)
        return res
