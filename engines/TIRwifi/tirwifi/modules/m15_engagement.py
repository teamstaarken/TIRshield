"""M15: Engagement, Authorization, RBAC, Chain-of-Custody & Audit Management."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from ..core.models import ApprovedAPEntry, AuditLogEntry, EngagementRecord, OperatorRole, utc_now_iso
from ..core.oui import normalize_mac
from ..core.rbac import assert_role_permission
from ..core.storage import TIRwifiStorage


class EngagementManager:
    """M15: Lifecycle manager enforcing formal authorization, RBAC, testing windows, stop flags, and audit trails."""

    def __init__(self, storage: TIRwifiStorage | None = None) -> None:
        self.storage = storage or TIRwifiStorage()

    def create_engagement(
        self,
        *,
        engagement_id: str,
        client_name: str,
        project_name: str = "Enterprise Wireless Security Assessment",
        assessor_name: str = "TIRwifi Assessment Team",
        operator_role: OperatorRole = OperatorRole.LEAD_ASSESSOR,
        location: str = "Primary Campus",
        site_id: str = "SITE-PRIMARY",
        sensor_id: str = "",
        authorized_ssids: list[str] | None = None,
        authorized_bssids: list[str] | None = None,
        authorized_cidrs: list[str] | None = None,
        corporate_ssids: list[str] | None = None,
        guest_ssids: list[str] | None = None,
        corporate_test_targets: list[str] | None = None,
        client_authorization_ref: str = "",
        authorization_document_path: str = "",
        authorization_confirmed: bool = False,
        testing_window_start: str = "",
        testing_window_end: str = "",
        evidence_directory: str = "",
        regulatory_region: str = "IN",
        retention_days: int = 90,
        permitted_tests: list[str] | None = None,
    ) -> EngagementRecord:
        assert_role_permission(operator_role, "engagement_create")
        doc_hash = ""
        if authorization_document_path and Path(authorization_document_path).exists():
            doc_hash = hashlib.sha256(Path(authorization_document_path).read_bytes()).hexdigest()

        ssids = list(authorized_ssids or [])
        corp = list(corporate_ssids or [])
        guest = list(guest_ssids or [])
        all_targets = list(dict.fromkeys(ssids + corp + guest + (authorized_cidrs or []) + (corporate_test_targets or [])))
        kwargs: dict[str, Any] = {}
        if permitted_tests is not None:
            kwargs["permitted_tests"] = list(dict.fromkeys(permitted_tests))
        elif authorization_confirmed and client_authorization_ref and (corporate_test_targets or authorized_cidrs):
            default_eng = EngagementRecord(engagement_id="TMP")
            kwargs["permitted_tests"] = list(dict.fromkeys([*default_eng.permitted_tests, "vlan_isolation"]))

        eng = EngagementRecord(
            engagement_id=engagement_id,
            client_name=client_name,
            project_name=project_name,
            assessor_name=assessor_name,
            operator_role=operator_role,
            location=location,
            site_id=site_id,
            sensor_id=sensor_id,
            regulatory_region=regulatory_region,
            authorized_ssids=list(dict.fromkeys(ssids + corp + guest)),
            authorized_bssids=[normalize_mac(b) for b in (authorized_bssids or []) if b.strip()],
            authorized_cidrs=list(authorized_cidrs or []),
            authorized_targets=all_targets,
            corporate_ssids=corp,
            guest_ssids=guest,
            corporate_test_targets=list(corporate_test_targets or []),
            client_authorization_ref=client_authorization_ref,
            authorization_document_path=authorization_document_path,
            signed_authorization_hash=doc_hash,
            authorization_confirmed=authorization_confirmed,
            testing_window_start=testing_window_start,
            testing_window_end=testing_window_end,
            retention_days=retention_days,
            evidence_directory=evidence_directory,
            status="Authorized" if authorization_confirmed else "Initialized",
            **kwargs,
        )
        self.storage.save_engagement(eng)
        self.storage.append_audit_log(
            AuditLogEntry(
                engagement_id=engagement_id,
                actor=assessor_name,
                operator_role=operator_role.value,
                action="engagement_created",
                module_id="M15",
                target=engagement_id,
                details=f"Client={client_name}, Authorized={authorization_confirmed}, AuthRef={client_authorization_ref}, DocHash={doc_hash[:12]}",
            )
        )
        return eng

    def authorize(
        self,
        engagement_id: str,
        authorization_ref: str = "",
        *,
        authorization_document_path: str = "",
        operator_role: OperatorRole = OperatorRole.LEAD_ASSESSOR,
        permit_active_tests: list[str] | None = None,
    ) -> EngagementRecord:
        assert_role_permission(operator_role, "engagement_authorize")
        eng = self._must_get(engagement_id)
        if not authorization_ref and not authorization_document_path and not eng.client_authorization_ref:
            raise ValueError("Authorization requires a written authorization reference (--auth-ref) or signed document (--auth-doc).")
        if authorization_ref:
            eng.client_authorization_ref = authorization_ref
        if authorization_document_path and Path(authorization_document_path).exists():
            eng.authorization_document_path = authorization_document_path
            eng.signed_authorization_hash = hashlib.sha256(Path(authorization_document_path).read_bytes()).hexdigest()
        for tname in permit_active_tests or []:
            if tname not in eng.permitted_tests:
                eng.permitted_tests.append(tname)
        eng.authorization_confirmed = True
        eng.status = "Authorized"
        self.storage.save_engagement(eng)
        self.storage.append_audit_log(
            AuditLogEntry(
                engagement_id=engagement_id,
                actor=eng.assessor_name,
                operator_role=operator_role.value,
                action="engagement_authorized",
                module_id="M15",
                details=f"AuthorizationRef={eng.client_authorization_ref}, DocHash={eng.signed_authorization_hash[:12]}",
            )
        )
        return eng

    def add_approved_ap(self, engagement_id: str, entry: ApprovedAPEntry) -> EngagementRecord:
        eng = self._must_get(engagement_id)
        entry.bssid = normalize_mac(entry.bssid)
        eng.approved_aps = [a for a in eng.approved_aps if normalize_mac(a.bssid) != entry.bssid] + [entry]
        if entry.ssid and entry.ssid not in eng.authorized_ssids:
            eng.authorized_ssids.append(entry.ssid)
        if entry.bssid and entry.bssid not in eng.authorized_bssids:
            eng.authorized_bssids.append(entry.bssid)
        self.storage.save_engagement(eng)
        self.storage.append_audit_log(
            AuditLogEntry(
                engagement_id=engagement_id,
                actor=eng.assessor_name,
                action="approved_ap_added",
                module_id="M15",
                target=entry.bssid,
                details=f"SSID={entry.ssid}, Vendor={entry.vendor}",
            )
        )
        return eng

    def set_stop(self, engagement_id: str, *, stop: bool = True) -> EngagementRecord:
        eng = self._must_get(engagement_id)
        eng.stop_requested = stop
        eng.status = "Stopped" if stop else "Authorized"
        self.storage.save_engagement(eng)
        self.storage.append_audit_log(
            AuditLogEntry(
                engagement_id=engagement_id,
                actor=eng.assessor_name,
                action="engagement_stop" if stop else "engagement_resume",
                module_id="M15",
            )
        )
        return eng

    def completion_summary(self, engagement_id: str) -> dict[str, Any]:
        eng = self._must_get(engagement_id)
        findings = self.storage.list_findings(engagement_id)
        aps = self.storage.list_access_points(engagement_id)
        bts = self.storage.list_bluetooth_devices(engagement_id)
        ev = self.storage.list_evidence(engagement_id)
        logs = self.storage.list_audit_logs(engagement_id)
        integrity = self.storage.verify_integrity()
        eng.status = "Completed"
        eng.updated_at = utc_now_iso()
        self.storage.save_engagement(eng)
        return {
            "engagement_id": engagement_id,
            "client_name": eng.client_name,
            "status": eng.status,
            "access_points_count": len(aps),
            "bluetooth_devices_count": len(bts),
            "findings_count": len(findings),
            "evidence_items_count": len(ev),
            "audit_log_entries": len(logs),
            "audit_chain_ok": integrity["audit_chain_ok"],
            "completed_at": eng.updated_at,
        }

    def _must_get(self, engagement_id: str) -> EngagementRecord:
        eng = self.storage.get_engagement(engagement_id)
        if eng is None:
            raise KeyError(f"Engagement '{engagement_id}' not found.")
        return eng
