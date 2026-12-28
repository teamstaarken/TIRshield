"""Finding deduplication, validation enforcement, and TIR Ecosystem cross-tool import/export & correlation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .. import SCHEMA_VERSION, __version__
from .models import (
    DiscoveryAsset,
    EngagementRecord,
    EvidenceItem,
    Finding,
    Severity,
    ValidationStatus,
    utc_now_iso,
)
from .secrets import SecretRedactor


def deduplicate_and_assign_ids(
    findings: list[Finding],
    *,
    starting_number: int = 1,
) -> list[Finding]:
    """Merge duplicate findings by fingerprint while preserving unique evidence and assigning TIRDB-NNN IDs."""
    merged: dict[str, Finding] = {}
    order: list[str] = []

    for item in findings:
        fp = item.fingerprint
        if fp not in merged:
            merged[fp] = item.model_copy(deep=True)
            order.append(fp)
            continue

        existing = merged[fp]
        # Prefer Confirmed over Suspected/Potentially Affected
        if (
            existing.validation_status != ValidationStatus.CONFIRMED
            and item.validation_status == ValidationStatus.CONFIRMED
        ):
            existing.validation_status = ValidationStatus.CONFIRMED
            existing.confidence = "High"
        if item.evidence and item.evidence not in existing.evidence:
            existing.evidence = f"{existing.evidence}\n\n[Correlated Evidence]\n{item.evidence}".strip()
        for eid in item.evidence_ids:
            if eid not in existing.evidence_ids:
                existing.evidence_ids.append(eid)
        for ref in item.references:
            if ref not in existing.references:
                existing.references.append(ref)

    seq = starting_number
    result: list[Finding] = []
    for fp in order:
        f = merged[fp]
        if not f.finding_id or f.finding_id.startswith("TEMP-"):
            f.finding_id = f"TIRDB-{seq:03d}"
            seq += 1
        result.append(f)
    return result


class TIREcosystemIntegrator:
    """Standard JSON import/export and cross-tool correlation with TIRtcp, TIRweb, TIRapi, and TIRcloud."""

    SUPPORTED_SOURCES = ("tirtcp", "tirweb", "tirapi", "tircloud", "tirdb")

    @staticmethod
    def export_engagement_bundle(
        *,
        engagement: EngagementRecord,
        discovered: list[DiscoveryAsset],
        findings: list[Finding],
        evidence: list[EvidenceItem],
    ) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "tool": "TIRdb",
            "tool_version": __version__,
            "exported_at": utc_now_iso(),
            "engagement": engagement.model_dump(),
            "discovered_databases": [d.model_dump() for d in discovered],
            "findings": [f.model_dump() for f in findings],
            "evidence_metadata": [e.model_dump() for e in evidence],
        }

    @classmethod
    def import_external_report(
        cls,
        *,
        source_tool: str,
        file_path: Path,
        engagement_id: str,
        starting_finding_number: int = 1,
    ) -> tuple[list[DiscoveryAsset], list[Finding]]:
        """Ingest JSON exports from TIRtcp, TIRweb, TIRapi, TIRcloud, or TIRdb without external dependencies."""
        src = source_tool.strip().lower()
        if src not in cls.SUPPORTED_SOURCES:
            raise ValueError(f"Unsupported TIR source '{source_tool}'. Supported: {', '.join(cls.SUPPORTED_SOURCES)}")

        payload = json.loads(Path(file_path).read_text(encoding="utf-8"))
        discovered: list[DiscoveryAsset] = []
        findings: list[Finding] = []
        seq = starting_finding_number

        # 1. Native TIRdb bundle
        if src == "tirdb":
            for d in payload.get("discovered_databases", []):
                discovered.append(DiscoveryAsset.model_validate(d))
            for f in payload.get("findings", []):
                item = Finding.model_validate(f)
                item.engagement_id = engagement_id
                findings.append(item)
            return discovered, findings

        # 2. Discovered network/database services from TIRtcp / TIRcloud
        for asset in payload.get("discovered_services", payload.get("database_assets", [])):
            port = int(asset.get("port", 0) or 0)
            host = str(asset.get("host") or asset.get("ip") or asset.get("endpoint") or "unknown")
            db_type = str(asset.get("database_type") or asset.get("service") or "unknown").lower()
            if port or db_type != "unknown":
                discovered.append(
                    DiscoveryAsset(
                        target_host=host,
                        database_type=db_type,
                        version=str(asset.get("version", "Unknown")),
                        port=port or 0,
                        banner=str(asset.get("banner", "")),
                        metadata={"imported_from": src},
                    )
                )

        # 3. Findings list (supports TIRweb `results[].findings[]`, TIRtcp `findings[]`, TIRapi/TIRcloud `findings[]`, and SARIF v2.1.0 `runs[].results[]`)
        raw_findings: list[dict[str, Any]] = []
        if isinstance(payload.get("findings"), list):
            raw_findings.extend(payload["findings"])
        for res in payload.get("results", []):
            if isinstance(res, dict) and isinstance(res.get("findings"), list):
                for rf in res["findings"]:
                    merged_rf = dict(rf)
                    merged_rf.setdefault("check_id", res.get("check_id", ""))
                    raw_findings.append(merged_rf)
        # SARIF v2.1.0 ingestion
        for run in payload.get("runs", []):
            if not isinstance(run, dict):
                continue
            rules = {
                r.get("id"): r
                for r in run.get("tool", {}).get("driver", {}).get("rules", [])
                if isinstance(r, dict) and r.get("id")
            }
            for sres in run.get("results", []):
                if not isinstance(sres, dict):
                    continue
                rid = str(sres.get("ruleId", "SARIF-RULE"))
                rule_meta = rules.get(rid, {})
                lvl = str(sres.get("level", "warning")).lower()
                sev = "High" if lvl == "error" else ("Medium" if lvl == "warning" else "Low")
                msg_text = str(sres.get("message", {}).get("text", rid))
                loc_uri = ""
                locs = sres.get("locations", [])
                if locs and isinstance(locs[0], dict):
                    loc_uri = str(locs[0].get("physicalLocation", {}).get("artifactLocation", {}).get("uri", ""))
                raw_findings.append(
                    {
                        "check_id": rid,
                        "title": str(rule_meta.get("shortDescription", {}).get("text", rid)),
                        "severity": sev,
                        "host": loc_uri or payload.get("target") or "imported-host",
                        "evidence": msg_text,
                        "remediation": str(rule_meta.get("help", {}).get("text", "")),
                    }
                )

        db_keywords = ("sql", "database", "mysql", "postgres", "mssql", "oracle", "mongo", "sqlite", "rds", "redis")
        for rf in raw_findings:
            title = str(rf.get("title") or rf.get("finding_title") or "Imported Finding")
            desc = str(rf.get("description") or rf.get("summary") or rf.get("evidence") or title)
            combined = f"{title} {desc} {rf.get('category', '')}".lower()
            # Import DB-relevant findings or explicit DB-tagged records
            if src in ("tirtcp", "tirweb", "tirapi", "tircloud") and (
                any(k in combined for k in db_keywords) or rf.get("database_type")
            ):
                host = str(rf.get("host") or rf.get("affected_asset") or rf.get("endpoint") or payload.get("target") or "imported-host")
                findings.append(
                    Finding(
                        finding_id=f"TIRDB-{seq:03d}",
                        title=f"[{src.upper()}] {title}",
                        severity=Severity(str(rf.get("severity", "Medium"))),
                        cvss_score=float(rf.get("cvss_score", 5.0) or 5.0),
                        cwe=str(rf.get("cwe") or "CWE-200"),
                        database_type=str(rf.get("database_type") or "application-database"),
                        database_version=str(rf.get("database_version") or "Unknown"),
                        host=host,
                        port=int(rf.get("port", 0) or 0),
                        database_name=str(rf.get("database_name") or ""),
                        affected_component=str(rf.get("affected_component") or rf.get("endpoint") or rf.get("affected_asset") or host),
                        description=SecretRedactor.redact_text(desc),
                        impact=str(rf.get("impact") or "Correlated database exposure or application-to-database vulnerability."),
                        evidence=SecretRedactor.redact_text(json.dumps(rf.get("evidence", "")) if isinstance(rf.get("evidence"), dict) else str(rf.get("evidence", ""))),
                        reproduction_steps=[f"Imported and correlated from {src.upper()} output: {Path(file_path).name}"],
                        poc=str(rf.get("poc") or f"See correlated {src.upper()} check {rf.get('check_id', rf.get('rule_id', ''))}"),
                        root_cause=str(rf.get("root_cause") or f"Identified by {src.upper()} and correlated with TIRdb engagement."),
                        remediation=str(rf.get("remediation") or "Remediate database exposure/application query vulnerability and retest."),
                        references=[str(rf.get("cve"))] if rf.get("cve") else [],
                        engagement_id=engagement_id,
                        module_id="M12" if src in ("tirweb", "tirapi") else "M11",
                        check_id=str(rf.get("check_id") or rf.get("rule_id") or f"CORR-{src.upper()}"),
                        validation_status=ValidationStatus.CONFIRMED
                        if str(rf.get("confidence", "")).upper() in ("CONFIRMED", "HIGH")
                        else ValidationStatus.SUSPECTED,
                        source_tool=src.upper(),
                    )
                )
                seq += 1

        return discovered, findings

    @staticmethod
    def correlate_findings(findings: list[Finding]) -> list[dict[str, Any]]:
        """Group related database, network, and application findings sharing a host or database target."""
        by_host: dict[str, list[Finding]] = {}
        for f in findings:
            by_host.setdefault(f.host, []).append(f)

        correlations: list[dict[str, Any]] = []
        for host, group in by_host.items():
            sources = sorted({f.source_tool for f in group})
            modules = sorted({f.module_id for f in group if f.module_id})
            if len(group) > 1 or len(sources) > 1:
                correlations.append(
                    {
                        "host": host,
                        "finding_ids": [f.finding_id for f in group],
                        "sources": sources,
                        "modules": modules,
                        "highest_severity": min(
                            group,
                            key=lambda x: {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}.get(
                                x.severity.value, 5
                            ),
                        ).severity.value,
                        "summary": f"{len(group)} correlated findings across {', '.join(sources)} targeting {host}.",
                    }
                )
        return correlations
