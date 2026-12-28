"""Wireless security compliance mapping engine (ISO 27001, NIST CSF, CIS v8, PCI DSS, DPDP, CERT-In, RBI)."""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any

import yaml

from .models import ComplianceReference, Finding

_DEFAULT_COMPLIANCE_MAP = Path(__file__).resolve().parent.parent / "data" / "compliance_map.yaml"

_MODULE_ALIASES = {
    "m01": "discovery",
    "m1": "discovery",
    "m02": "rogue_ap",
    "m2": "rogue_ap",
    "m03": "wpa_security",
    "m3": "wpa_security",
    "m04": "enterprise_eap",
    "m4": "enterprise_eap",
    "m05": "evil_twin",
    "m5": "evil_twin",
    "m06": "vlan_isolation",
    "m6": "vlan_isolation",
    "m07": "bluetooth_ble",
    "m7": "bluetooth_ble",
    "m08": "infrastructure_cfg",
    "m8": "infrastructure_cfg",
    "m09": "vulnerability",
    "m9": "vulnerability",
    "m10": "client_security",
    "m11": "monitoring",
    "m12": "mapping",
    "m13": "pentest_validation",
    "m14": "reporting",
    "m15": "engagement",
    "m16": "protocol_security",
    "m17": "rf_spectrum",
    "m18": "nac_assessment",
    "m19": "network_services",
    "m20": "iot_security",
    "m21": "roaming_client",
    "m22": "benchmarking",
    "m23": "advanced_bluetooth",
    "m24": "threat_correlation",
    "m25": "multisite_monitoring",
    "m26": "attack_surface",
    "m27": "radius_auth",
    "m28": "resilience",
    "m29": "config_drift",
    "m30": "credential_exposure",
    "m31": "advanced_segmentation",
    "m32": "asset_fingerprinting",
    "m33": "compliance_benchmark",
    "m34": "coverage_engine",
    "m35": "quality_verification",
    "m36": "intelligent_autodiscovery",
    "m37": "credential_management",
    "m38": "controller_integration",
    "m39": "automated_client_assessment",
    "m40": "radius_nac_assessment",
    "m41": "segmentation_reachability",
    "m42": "wireless_config_drift",
    "m43": "continuous_monitoring",
    "m44": "automated_evidence_qa",
}


class ComplianceMapper:
    """Maps TIRwifi module findings to supporting governance controls."""

    def __init__(self, map_path: Path | None = None) -> None:
        self.map_path = Path(map_path or _DEFAULT_COMPLIANCE_MAP)
        raw = yaml.safe_load(self.map_path.read_text(encoding="utf-8"))
        self.interpretation_note: str = str(raw.get("interpretation_note", "")).strip()
        self.frameworks: list[dict[str, str]] = list(raw.get("frameworks", []))
        self._framework_names = {fw["id"]: fw["name"] for fw in self.frameworks if "id" in fw and "name" in fw}
        self._mappings: dict[str, dict[str, list[str]]] = dict(raw.get("mappings", {}))

    def refs_for_module(self, module_key: str) -> list[ComplianceReference]:
        norm = _MODULE_ALIASES.get(module_key.strip().lower(), module_key.strip().lower())
        mod_map = self._mappings.get(norm, {})
        refs: list[ComplianceReference] = []
        for fw_id, controls in mod_map.items():
            fw_name = self._framework_names.get(fw_id, fw_id)
            for ctrl in controls:
                refs.append(
                    ComplianceReference(
                        framework=fw_name,
                        control_id=ctrl,
                        relation="supporting_evidence",
                        note=self.interpretation_note or "Supporting indicator; final interpretation rests with assessor.",
                    )
                )
        return refs

    def enrich_finding(self, finding: Finding, module_key: str | None = None) -> Finding:
        key = module_key or finding.module_id or ""
        if not finding.compliance_refs and key:
            finding.compliance_refs = self.refs_for_module(key)
        return finding

    def build_compliance_matrix(self, findings: list[Finding]) -> dict[str, list[dict[str, Any]]]:
        matrix: dict[str, list[dict[str, Any]]] = defaultdict(list)
        seen: set[tuple[str, str, str]] = set()
        for finding in findings:
            refs = finding.compliance_refs or self.refs_for_module(finding.module_id)
            for ref in refs:
                k = (ref.framework, ref.control_id, finding.finding_id)
                if k in seen:
                    continue
                seen.add(k)
                matrix[ref.framework].append(
                    {
                        "control_id": ref.control_id,
                        "finding_id": finding.finding_id,
                        "title": finding.title,
                        "severity": finding.severity.value,
                        "affected_asset": finding.affected_asset,
                        "validation_status": finding.validation_status.value,
                        "retest_status": finding.retest_status.value,
                    }
                )
        return dict(matrix)
