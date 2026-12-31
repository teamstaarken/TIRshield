from __future__ import annotations

"""
TIRad v1.0.0 Internal Network Assessment Runner (scope-gated, read-only).
"""

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from tirad.core.catalog import enrich_findings
from tirad.core.schema import Finding
from tirad.core.scope import ScopeEngine
from tirad.core.vault import redact_obj
from tirad.modules.network.assets import build_asset_relationship_model
from tirad.modules.network.discovery import discover_internal_assets
from tirad.modules.network.dns import audit_dns_security
from tirad.modules.network.endpoints import audit_endpoint_posture
from tirad.modules.network.ipv6 import audit_ipv6_posture
from tirad.modules.network.ntlm import correlate_ntlm_posture
from tirad.modules.network.protocols import audit_protocol_intelligence
from tirad.modules.network.segmentation import audit_segmentation_and_dns, validate_segmentation_policies
from tirad.modules.network.services import evaluate_service_records, probe_discovered_services_live
from tirad.modules.network.smb import audit_smb_hosts
from tirad.modules.network.snmp import audit_snmp_records
from tirad.modules.network.tls import audit_internal_tls


def run_network_assessment(
    *,
    target_specs: Optional[List[str]] = None,
    snapshot_data: Optional[Dict[str, Any]] = None,
    snapshot_path: Optional[Path] = None,
    scope: Optional[ScopeEngine] = None,
    ldap_records: Optional[List[Dict[str, Any]]] = None,
    adcs_records: Optional[List[Dict[str, Any]]] = None,
    extra_snmp_records: Optional[List[Dict[str, Any]]] = None,
    timeout: float = 2.0,
    max_workers: int = 16,
    max_hosts: int = 1024,
    enable_live_service_probes: bool = True,
) -> Tuple[Dict[str, Any], List[Finding]]:
    snap: Dict[str, Any] = dict(snapshot_data or {})
    if not snap and snapshot_path and Path(snapshot_path).exists():
        snap = json.loads(Path(snapshot_path).read_text(encoding="utf-8-sig", errors="replace"))

    findings: List[Finding] = []
    assets, blocked, disc_findings = discover_internal_assets(
        target_specs=list(target_specs or []),
        scope=scope,
        timeout=timeout,
        max_workers=max_workers,
        max_hosts=max_hosts,
        offline_assets=snap.get("assets") if "assets" in snap else None,
    )
    findings.extend(disc_findings)

    smb_records, smb_findings = audit_smb_hosts(
        assets, scope=scope, offline_records=snap.get("smb") if "smb" in snap else None, timeout=timeout,
    )
    findings.extend(smb_findings)

    tls_records, tls_findings = audit_internal_tls(
        assets, scope=scope, offline_records=snap.get("tls") if "tls" in snap else None, timeout=timeout,
    )
    findings.extend(tls_findings)

    findings.extend(correlate_ntlm_posture(
        smb_records=smb_records,
        ldap_records=ldap_records if ldap_records is not None else snap.get("ldap"),
        ntlm_policies=snap.get("ntlm_policies"),
        adcs_records=adcs_records if adcs_records is not None else (snap.get("adcs") or {}).get("certificate_authorities"),
    ))

    svc_records = list(snap.get("services") or [])
    if not svc_records and enable_live_service_probes and assets:
        svc_records = probe_discovered_services_live(assets, scope=scope, timeout=timeout)
    findings.extend(evaluate_service_records(svc_records))

    seg_edges, seg_findings = audit_segmentation_and_dns(
        assets,
        segmentation_data=snap.get("network_segmentation"),
        dns_security=snap.get("dns_security"),
    )
    findings.extend(seg_findings)
    # Dedicated M9 DNS & M10 SNMP modules
    findings.extend(audit_dns_security(snap.get("dns_security")))
    snmp_records = list(snap.get("snmp") or []) + list(extra_snmp_records or [])
    findings.extend(audit_snmp_records(snmp_records))

    # M22 (A4): Offline Windows Endpoint Security Posture
    ep_findings, ep_summary = audit_endpoint_posture(list(snap.get("endpoints") or snap.get("endpoint_baselines") or []))
    findings.extend(ep_findings)

    # M25 (C1/C3): Network Protocol Intelligence & IPv6 Posture
    proto_findings, proto_summary = audit_protocol_intelligence(list(snap.get("protocols") or svc_records))
    findings.extend(proto_findings)
    ipv6_findings, ipv6_summary = audit_ipv6_posture(snap.get("ipv6_security"))
    findings.extend(ipv6_findings)

    # M26 (C2/C4): Policy-Based Segmentation Validator & Asset Relationship Model
    seg_pol_edges, seg_pol_findings, seg_pol_report = validate_segmentation_policies(snap.get("network_segmentation"))
    findings.extend(seg_pol_findings)
    if seg_pol_edges:
        seg_edges.extend(seg_pol_edges)
    asset_model = build_asset_relationship_model(assets=assets, ad_data=snap)

    for f in findings:
        f.evidence = redact_obj(f.evidence)
    enrich_findings(findings)

    summary = {
        "module": "TIRNET",
        "hosts_discovered": len([a for a in assets if a.get("reachable")]),
        "hosts_blocked_by_scope": len(blocked),
        "smb_hosts_assessed": len(smb_records),
        "tls_endpoints_assessed": len(tls_records),
        "services_assessed": len(svc_records),
        "snmp_records_assessed": len(snmp_records),
        "smb_records": smb_records,
        "endpoint_summary": ep_summary,
        "protocol_summary": proto_summary,
        "ipv6_summary": ipv6_summary,
        "segmentation_validation_report": seg_pol_report,
        "asset_relationship_model": asset_model,
        "assets": assets,
        "segmentation_edges": seg_edges,
        "findings_count": len(findings),
    }
    return summary, findings
