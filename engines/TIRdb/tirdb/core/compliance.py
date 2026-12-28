"""Configurable, version-controlled Database Security Compliance Mapping Engine."""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any

import yaml

from .models import ComplianceReference, Finding

_DEFAULT_COMPLIANCE_MAP = Path(__file__).resolve().parent.parent / "data" / "rules" / "compliance_map.yaml"


class ComplianceMapper:
    """Maps TIRdb module findings to supporting controls across 8 compliance frameworks."""

    def __init__(self, map_path: Path | None = None) -> None:
        self.map_path = Path(map_path or _DEFAULT_COMPLIANCE_MAP)
        raw = yaml.safe_load(self.map_path.read_text(encoding="utf-8"))
        self.schema_version: str = str(raw.get("schema_version", "1.0.0"))
        self.version: str = str(raw.get("version", "2026.12"))
        self.interpretation_note: str = str(raw.get("interpretation_note", "")).strip()
        self.frameworks: list[dict[str, str]] = list(raw.get("frameworks", []))
        self._framework_names: dict[str, str] = {
            fw["id"]: fw["name"] for fw in self.frameworks if "id" in fw and "name" in fw
        }
        self._mappings: dict[str, dict[str, list[str]]] = dict(raw.get("mappings", {}))

    def refs_for_module(self, module_key: str) -> list[ComplianceReference]:
        key = module_key.strip().lower()
        module_map = self._mappings.get(key, {})
        refs: list[ComplianceReference] = []
        for fw_id, controls in module_map.items():
            fw_name = self._framework_names.get(fw_id, fw_id)
            for ctrl in controls:
                refs.append(
                    ComplianceReference(
                        framework=fw_name,
                        control_id=ctrl,
                        relation="supporting_evidence",
                        note=self.interpretation_note
                        or "Supporting indicator only; final compliance interpretation rests with the assessor.",
                    )
                )
        return refs

    def enrich_finding(self, finding: Finding, module_key: str | None = None) -> Finding:
        key = (module_key or finding.module_id or "").lower()
        # Normalize M01/M1 prefixes to mapping keys
        aliases = {
            "m1": "discovery",
            "m01": "discovery",
            "m2": "authentication",
            "m02": "authentication",
            "m3": "sqli",
            "m03": "sqli",
            "m4": "nosqli",
            "m04": "nosqli",
            "m5": "privileges",
            "m05": "privileges",
            "m6": "procedures",
            "m06": "procedures",
            "m7": "encryption",
            "m07": "encryption",
            "m8": "backup",
            "m08": "backup",
            "m9": "audit",
            "m09": "audit",
            "m10": "cve",
            "m11": "network",
            "m12": "app_integration",
            "m13": "lateral_movement",
        }
        normalized = aliases.get(key, key)
        if not finding.compliance_refs:
            finding.compliance_refs = self.refs_for_module(normalized)
        return finding

    def build_compliance_matrix(self, findings: list[Finding]) -> dict[str, list[dict[str, Any]]]:
        """Group findings by compliance framework & control without auto-declaring legal violations."""
        matrix: dict[str, list[dict[str, Any]]] = defaultdict(list)
        seen: set[tuple[str, str, str]] = set()
        for finding in findings:
            refs = finding.compliance_refs or self.refs_for_module(finding.module_id)
            for ref in refs:
                dedup_key = (ref.framework, ref.control_id, finding.finding_id)
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)
                matrix[ref.framework].append(
                    {
                        "control_id": ref.control_id,
                        "finding_id": finding.finding_id,
                        "title": finding.title,
                        "severity": finding.severity.value,
                        "validation_status": finding.validation_status.value,
                        "retest_status": finding.retest_status.value,
                        "relation": ref.relation,
                        "assessor_interpretation": "Required (supporting technical evidence)",
                    }
                )
        return dict(matrix)
