"""Centralized Finding Lifecycle and Deduplication Engine (Issue 4)."""

from __future__ import annotations

import hashlib
import re

from .models import EvidenceLevel, Finding, ValidationStatus

_E_LEVEL_RANK = {
    EvidenceLevel.E1: 1,
    EvidenceLevel.E2: 2,
    EvidenceLevel.E3: 3,
    EvidenceLevel.E4: 4,
    EvidenceLevel.E5: 5,
}

_STATUS_RANK = {
    ValidationStatus.FALSE_POSITIVE: 0,
    ValidationStatus.NOT_AFFECTED: 1,
    ValidationStatus.MITIGATED: 1,
    ValidationStatus.UNABLE_TO_DETERMINE: 2,
    ValidationStatus.INCONCLUSIVE: 2,
    ValidationStatus.UNVERIFIED: 2,
    ValidationStatus.POTENTIALLY_AFFECTED: 3,
    ValidationStatus.SUSPECTED: 3,
    ValidationStatus.CONFIRMED_AFFECTED: 4,
    ValidationStatus.CONFIRMED: 5,
}


def _normalize_logical_asset(finding: Finding) -> str:
    """Normalize asset key so repeated observations or physical dual-band radios on protocol checks unify cleanly."""
    check_u = (finding.check_id or "").upper()
    comp_l = (finding.affected_component or "").lower()
    asset = (finding.affected_asset or "").strip()

    # For generic AP/protocol advisories (e.g. KRACK without confirmed per-radio divergence), group by SSID/device name
    if ("13077" in check_u or "krack" in comp_l) and "(" in asset:
        base_ssid = asset.split("(", 1)[0].strip()
        mac_prefix = re.sub(r"[^0-9A-Fa-f]", "", finding.mac_bssid or "")[:10].upper()
        if base_ssid:
            return f"{base_ssid.lower()}|{mac_prefix}" if mac_prefix else base_ssid.lower()

    ident = (finding.mac_bssid or finding.affected_asset or finding.ip_address or "unknown").strip().lower()
    return re.sub(r"\s+", " ", ident)


class FindingLifecycleEngine:
    """Assigns stable 4-part lifecycle identifiers and deduplicates cross-module findings."""

    @staticmethod
    def compute_stable_fingerprint(finding: Finding) -> str:
        """Compute canonical fingerprint: Engagement + Asset + Rule + Affected Component."""
        eng = finding.engagement_id.strip().lower()
        asset = _normalize_logical_asset(finding)
        rule = (finding.check_id or finding.title).strip().lower()
        comp = (finding.affected_component or finding.check_id or finding.module_id or "general").strip().lower()
        raw = f"{eng}|{asset}|{rule}|{comp}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    @classmethod
    def normalize_finding_ids(cls, finding: Finding) -> Finding:
        """Ensure separate Finding, Detection Event, Evidence, and Retest identifiers exist."""
        finding.fingerprint = cls.compute_stable_fingerprint(finding)
        if not finding.retest_id:
            ret_seed = f"{finding.engagement_id}|{finding.fingerprint}".encode()
            finding.retest_id = f"RET-{hashlib.sha256(ret_seed).hexdigest()[:8].upper()}"
        return finding

    @classmethod
    def deduplicate_and_assign_ids(
        cls,
        findings: list[Finding],
        *,
        starting_number: int = 1,
    ) -> list[Finding]:
        """Deduplicate cross-module/multi-scan findings and assign canonical TIRWIFI-NNN IDs."""
        merged: dict[str, Finding] = {}
        order: list[str] = []

        for item in findings:
            clone = cls.normalize_finding_ids(item.model_copy(deep=True))
            fp = clone.fingerprint
            if fp not in merged:
                if clone.module_id and clone.module_id not in clone.corroborated_by_modules:
                    clone.corroborated_by_modules.append(clone.module_id)
                merged[fp] = clone
                order.append(fp)
                continue

            existing = merged[fp]
            if clone.module_id and clone.module_id not in existing.corroborated_by_modules:
                existing.corroborated_by_modules.append(clone.module_id)
                existing.corroborated_by_modules.sort()

            # Promote validation status ONLY if higher strength status exists (never E1 overriding confirmed E2+)
            if _STATUS_RANK.get(clone.validation_status, 0) > _STATUS_RANK.get(existing.validation_status, 0):
                existing.validation_status = clone.validation_status
            if _E_LEVEL_RANK.get(clone.evidence_level, 1) > _E_LEVEL_RANK.get(existing.evidence_level, 1):
                existing.evidence_level = clone.evidence_level

            if len(existing.corroborated_by_modules) >= 2 and existing.validation_status in (
                ValidationStatus.CONFIRMED,
                ValidationStatus.CONFIRMED_AFFECTED,
            ):
                existing.evidence_level = EvidenceLevel.E5

            if clone.detection_event_id and clone.detection_event_id not in existing.evidence:
                existing.evidence = (
                    f"{existing.evidence}\n\n[Correlated Detection {clone.detection_event_id}]\n{clone.evidence}".strip()
                )
            elif clone.evidence and clone.evidence not in existing.evidence:
                existing.evidence = f"{existing.evidence}\n\n[Correlated Evidence]\n{clone.evidence}".strip()

            for eid in clone.evidence_ids:
                if eid not in existing.evidence_ids:
                    existing.evidence_ids.append(eid)
            for ref in clone.references:
                if ref not in existing.references:
                    existing.references.append(ref)
            for cve in clone.cve_ids:
                if cve not in existing.cve_ids:
                    existing.cve_ids.append(cve)
            if not existing.mac_bssid and clone.mac_bssid:
                existing.mac_bssid = clone.mac_bssid
            elif clone.mac_bssid and clone.mac_bssid not in existing.mac_bssid:
                existing.mac_bssid = f"{existing.mac_bssid}, {clone.mac_bssid}"

        seq = starting_number
        used_canonical: set[str] = {
            f.finding_id for f in merged.values() if f.finding_id and not f.finding_id.startswith("TEMP-")
        }
        result: list[Finding] = []
        for fp in order:
            f = merged[fp]
            if not f.finding_id or f.finding_id.startswith("TEMP-"):
                candidate = f"TIRWIFI-{seq:03d}"
                while candidate in used_canonical:
                    seq += 1
                    candidate = f"TIRWIFI-{seq:03d}"
                f.finding_id = candidate
                used_canonical.add(candidate)
                seq += 1
            result.append(f)
        return result
