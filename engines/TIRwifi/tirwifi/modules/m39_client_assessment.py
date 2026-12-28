"""M39: Automated Wireless Client Assessment (Windows WLAN, Linux NM/wpa_supplicant, EAP/cert/roaming)."""

from __future__ import annotations

import time
from pathlib import Path

from ..core.lifecycle import FindingLifecycleEngine
from ..core.models import (
    AccessPointRecord,
    DetectionMethod,
    EngagementRecord,
    EvidenceLevel,
    ModuleExecutionResult,
    ModuleExecutionStatus,
    WirelessClientRecord,
)
from .base import BaseWirelessModule
from .m04_enterprise_eap import EnterpriseEAPModule
from .m10_client_security import ClientSecurityModule, collect_local_wlan_profile_texts
from .m21_roaming_client import RoamingClientModule
from .m30_credential_exposure import CredentialSecretExposureModule


class AutomatedClientAssessmentModule(BaseWirelessModule):
    """M39: Unifies endpoint OS WLAN profile collection, EAP cert checks, weak cipher checks, secrets & roaming."""

    module_id = "M39"
    module_name = "Automated Wireless Client Assessment"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        access_points: list[AccessPointRecord] | None = None,
        clients: list[WirelessClientRecord] | None = None,
        client_profile_paths: list[Path] | None = None,
        collect_local_os_profiles: bool = True,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        aps = list(access_points or (self.storage.list_access_points(engagement.engagement_id) if self.storage else []))
        cli_list = list(clients or (self.storage.list_wireless_clients(engagement.engagement_id) if self.storage else []))
        paths = list(client_profile_paths or [])

        local_collected: list[tuple[str, str, str]] = (
            collect_local_wlan_profile_texts() if (collect_local_os_profiles and not paths) else []
        )

        m04 = EnterpriseEAPModule(self.storage, self.compliance).run(
            engagement, access_points=aps, client_profile_paths=paths
        )
        m10 = ClientSecurityModule(self.storage, self.compliance).run(
            engagement,
            clients=cli_list,
            client_profile_paths=paths,
            collect_local_profiles=collect_local_os_profiles and not paths,
        )
        m21 = RoamingClientModule(self.storage, self.compliance).run(
            engagement, access_points=aps, clients=cli_list, client_profile_paths=paths
        )
        m30 = CredentialSecretExposureModule(self.storage, self.compliance).run(
            engagement, client_profile_paths=paths
        )

        merged_findings = FindingLifecycleEngine.deduplicate_and_assign_ids(
            list(m04.findings) + list(m10.findings) + list(m21.findings) + list(m30.findings)
        )
        for f in merged_findings:
            f.module_id = self.module_id

        total_assets = max(
            len(cli_list) + len(paths) + len(local_collected),
            m10.assets_in_scope,
            m21.assets_in_scope,
        )
        tested_assets = max(
            len(cli_list) + len(paths) + len(local_collected),
            m10.assets_tested,
        )
        status = (
            ModuleExecutionStatus.NOT_APPLICABLE
            if total_assets == 0
            else (
                ModuleExecutionStatus.COMPLETED
                if (paths or local_collected or (cli_list and m10.status == ModuleExecutionStatus.COMPLETED))
                else ModuleExecutionStatus.PARTIAL
            )
        )

        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="automated_client_assessment",
            title="M39 Automated Wireless Client & Endpoint Profile Assessment",
            content={
                "clients_evaluated": len(cli_list),
                "explicit_profiles_evaluated": len(paths),
                "local_os_profiles_inspected": len(local_collected),
                "merged_findings_count": len(merged_findings),
                "sub_modules": ["M04", "M10", "M21", "M30"],
            },
            detection_method=DetectionMethod.CONFIG_INSPECTION,
            evidence_level=EvidenceLevel.E2,
            filename_hint="m39_client_assessment.json",
        )
        res = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status=status,
            assets_discovered=total_assets,
            assets_in_scope=total_assets,
            assets_eligible=tested_assets,
            assets_tested=tested_assets,
            assets_assessed_ok=tested_assets,
            coverage_pct=round((tested_assets / max(1, total_assets)) * 100.0, 1) if total_assets else 0.0,
            missing_inputs=[] if (paths or local_collected) else ["Endpoint OS WLAN XML / NetworkManager profiles"],
            detection_tiers_used=[DetectionMethod.CONFIG_INSPECTION],
            wireless_clients=m10.wireless_clients,
            findings=merged_findings,
            evidence_items=[ev],
            artifacts={
                "local_profiles_count": len(local_collected),
                "sub_module_statuses": {
                    "M04": str(m04.status),
                    "M10": str(m10.status),
                    "M21": str(m21.status),
                    "M30": str(m30.status),
                },
            },
            summary=(
                f"Automated endpoint client assessment across {tested_assets} client/profile asset(s) "
                f"(local OS profiles={len(local_collected)}): raised {len(merged_findings)} finding(s)."
            ),
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(res)
        self.log_audit(engagement.engagement_id, "automated_client_assess", details=res.summary)
        return res
