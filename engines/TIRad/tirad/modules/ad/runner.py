from __future__ import annotations

"""
TIRad v1.0.0 Active Directory Assessment Runner (scope-gated, strictly read-only).
"""

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from tirad.core.catalog import enrich_findings
from tirad.core.schema import Confidence, EvidenceState, Finding, FindingStatus, Severity
from tirad.core.scope import ScopeEngine
from tirad.core.vault import redact_obj
from tirad.modules.ad.acl import audit_ad_acls
from tirad.modules.ad.adcs import audit_adcs_advanced, audit_adcs_posture
from tirad.modules.ad.auth_baseline import build_auth_security_baseline
from tirad.modules.ad.drift import analyze_privilege_drift
from tirad.modules.ad.gpo import audit_gpo_and_sysvol, audit_gpo_deep
from tirad.modules.ad.hybrid import audit_hybrid_and_lifecycle, audit_hybrid_deep
from tirad.modules.ad.kerberos import audit_kerberos_posture
from tirad.modules.ad.laps import audit_windows_laps
from tirad.modules.ad.ldap import evaluate_ldap_records, probe_ldap_dc_live
from tirad.modules.ad.lifecycle import audit_object_lifecycle_configurable
from tirad.modules.ad.posture import audit_ad_posture
from tirad.modules.ad.trusts import audit_ad_trusts


def run_ad_assessment(
    *,
    dc_host: Optional[str] = None,
    domain: Optional[str] = None,
    ad_data: Optional[Dict[str, Any]] = None,
    baseline_ad_data: Optional[Dict[str, Any]] = None,
    offline_bundle_path: Optional[Path] = None,
    sysvol_dir: Optional[Path] = None,
    scope: Optional[ScopeEngine] = None,
    timeout: float = 2.5,
    user_inactive_days: int = 90,
    computer_stale_days: int = 90,
    service_unused_days: int = 180,
) -> Tuple[Dict[str, Any], List[Finding]]:
    data: Dict[str, Any] = dict(ad_data or {"domain": domain or dc_host or "unknown.domain"})
    if ad_data is None and offline_bundle_path is not None:
        p = Path(offline_bundle_path)
        snap_file = p / "ad_snapshot.json" if p.is_dir() else p
        if not snap_file.exists():
            f = Finding(
                finding_id="TIRAD-ERR-000", module="TIRAD-CORE",
                title="Offline AD Snapshot Bundle Not Found",
                asset=str(snap_file), severity=Severity.INFO, confidence=Confidence.HIGH,
                status=FindingStatus.NOT_ASSESSED, evidence_state=EvidenceState.OBSERVED,
                summary=f"Offline bundle does not exist: {snap_file}",
                evidence={"requested_path": str(snap_file)},
            )
            enrich_findings([f])
            return {"module": "TIRAD", "error": "offline_bundle_missing", "findings_count": 1}, [f]
        data = json.loads(snap_file.read_text(encoding="utf-8-sig", errors="replace"))

    findings: List[Finding] = []
    ldap_records: List[Dict[str, Any]] = list(data.get("ldap") or [])
    blocked_dc = False

    if not ldap_records and dc_host:
        rec = probe_ldap_dc_live(dc_host, scope=scope, timeout=timeout)
        if rec.get("blocked_by_scope"):
            blocked_dc = True
            findings.append(Finding(
                finding_id="TIRAD-SCOPE-001", module="TIRAD-SCOPE",
                title="Domain Controller LDAP Probe Blocked by Scope Engine",
                asset=str(dc_host), severity=Severity.INFO, confidence=Confidence.HIGH,
                status=FindingStatus.BLOCKED_BY_SCOPE, evidence_state=EvidenceState.OBSERVED,
                summary=f"Blocked LDAP/LDAPS probe against '{dc_host}' ({rec.get('scope_reason')}).",
                evidence={"target": str(dc_host), "reason": rec.get("scope_reason")},
            ))
        else:
            ldap_records.append(rec)

    findings.extend(evaluate_ldap_records(ldap_records))
    findings.extend(audit_kerberos_posture(data))
    findings.extend(audit_ad_posture(data))
    findings.extend(audit_adcs_posture(data))
    findings.extend(audit_gpo_and_sysvol(data, sysvol_dir=sysvol_dir))
    findings.extend(audit_hybrid_and_lifecycle(data))
    acl_graph, acl_findings = audit_ad_acls(data)
    findings.extend(acl_findings)
    # Dedicated M12 AD Trusts module feeding external_trust edges to TIRAD-M19
    trust_edges, trust_findings = audit_ad_trusts(data)
    findings.extend(trust_findings)
    if trust_edges:
        acl_graph.setdefault("edges", []).extend(trust_edges)

    # M21: GPO deep analysis & ADCS advanced per-ESC prerequisite/drift engine
    gpo_edges, gpo_deep_findings, gpo_summary = audit_gpo_deep(data)
    findings.extend(gpo_deep_findings)
    if gpo_edges:
        acl_graph.setdefault("edges", []).extend(gpo_edges)
    prev_adcs = (baseline_ad_data or {}).get("adcs") if isinstance(baseline_ad_data, dict) else None
    adcs_adv_findings, adcs_adv_summary = audit_adcs_advanced(data, previous_adcs=prev_adcs)
    findings.extend(adcs_adv_findings)

    # M22: Windows LAPS (never reads managed passwords)
    laps_findings, laps_summary = audit_windows_laps(data)
    findings.extend(laps_findings)

    # M23: Privilege drift, configurable object lifecycle & deep hybrid identity
    drift_report, drift_findings = analyze_privilege_drift(data, baseline_ad=baseline_ad_data)
    findings.extend(drift_findings)
    life_findings, life_summary = audit_object_lifecycle_configurable(
        data,
        user_inactive_days=user_inactive_days,
        computer_stale_days=computer_stale_days,
        service_unused_days=service_unused_days,
    )
    findings.extend(life_findings)
    hybrid_deep_findings, hybrid_deep_summary = audit_hybrid_deep(data)
    findings.extend(hybrid_deep_findings)

    # M24: Centralized Windows Authentication Security Baseline
    auth_dashboard, auth_findings = build_auth_security_baseline(data, ldap_records=ldap_records)
    findings.extend(auth_findings)

    for f in findings:
        f.evidence = redact_obj(f.evidence)
    enrich_findings(findings)

    summary = {
        "module": "TIRAD",
        "domain": data.get("domain"),
        "blocked_by_scope": blocked_dc,
        "ldap_records": ldap_records,
        "adcs_cas": (data.get("adcs") or {}).get("certificate_authorities") or [],
        "acl_graph": acl_graph,
        "gpo_deep_summary": gpo_summary,
        "adcs_adv_summary": adcs_adv_summary,
        "laps_summary": laps_summary,
        "privilege_drift_report": drift_report,
        "lifecycle_summary": life_summary,
        "hybrid_deep_summary": hybrid_deep_summary,
        "auth_baseline_dashboard": auth_dashboard,
        "findings_count": len(findings),
    }
    return summary, findings
