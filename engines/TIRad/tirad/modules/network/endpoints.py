from __future__ import annotations

"""
TIRad M22 (A4) — Windows Endpoint Security Posture (Offline Inventory Ingestion).

Evaluates Credential Guard, LSA Protection (RunAsPPL), Defender/EDR, firewall
profiles, PowerShell security (CLM/ScriptBlock logging), RDP, WinRM, local
admin membership, patch status, and SMB posture without remote admin access.
"""

from typing import Any, Dict, List, Tuple

from tirad.core.schema import Confidence, EvidenceState, Finding, FindingStatus, Severity


def audit_endpoint_posture(endpoints: List[Dict[str, Any]]) -> Tuple[List[Finding], Dict[str, Any]]:
    recs = [e for e in (endpoints or []) if isinstance(e, dict)]
    if not recs:
        return [], {"endpoints_audited": 0}

    findings: List[Finding] = []
    cred_guard_gaps: List[str] = []
    lsa_ppl_gaps: List[str] = []
    edr_gaps: List[str] = []
    fw_gaps: List[str] = []
    ps_gaps: List[str] = []
    rdp_winrm_gaps: List[str] = []
    local_admin_sprawl: List[Dict[str, Any]] = []
    patch_gaps: List[Dict[str, Any]] = []
    smb_gaps: List[str] = []

    for ep in recs:
        host = str(ep.get("hostname") or ep.get("ip") or "endpoint")
        if ep.get("credential_guard_enabled") is False:
            cred_guard_gaps.append(host)
        if ep.get("lsa_ppl_enabled") is False:
            lsa_ppl_gaps.append(host)
        if ep.get("defender_enabled") is False or ep.get("edr_healthy") is False:
            edr_gaps.append(host)
        if ep.get("firewall_domain_enabled") is False or ep.get("firewall_private_enabled") is False or ep.get("firewall_public_enabled") is False:
            fw_gaps.append(host)
        if ep.get("powershell_scriptblock_logging") is False or ep.get("powershell_v2_enabled") is True or ep.get("powershell_clm_enabled") is False:
            ps_gaps.append(host)
        if ep.get("rdp_nla_required") is False or ep.get("winrm_http_enabled") is True:
            rdp_winrm_gaps.append(host)
        admins = [str(a) for a in (ep.get("local_admins") or [])]
        broad = [a for a in admins if any(tok in a.lower() for tok in ("domain users", "authenticated users", "everyone"))]
        if broad or len(admins) > 4:
            local_admin_sprawl.append({"host": host, "count": len(admins), "broad_groups": broad})
        missing_kb = int(ep.get("missing_security_updates") or 0)
        if missing_kb > 0 or ep.get("os_eol") is True:
            patch_gaps.append({"host": host, "missing_security_updates": missing_kb, "os_eol": bool(ep.get("os_eol"))})
        if ep.get("smb_signing_required") is False or ep.get("smbv1_enabled") is True:
            smb_gaps.append(host)

    def _emit(fid: str, title: str, sev: Severity, summary: str, ev: Dict[str, Any], rem: str, zone: str = "server_zone") -> None:
        findings.append(Finding(
            finding_id=fid, module="TIRNET-EP", title=title, asset="windows-endpoints",
            severity=sev, confidence=Confidence.HIGH, status=FindingStatus.FAIL,
            evidence_state=EvidenceState.OBSERVED, zone=zone, summary=summary,
            evidence={**ev, "detection_method": "offline_endpoint_inventory"}, remediation=rem,
        ))

    if cred_guard_gaps or lsa_ppl_gaps:
        _emit(
            "TIRNET-EP-001", "Endpoint Credential Protection Gaps (Credential Guard / LSA PPL)",
            Severity.HIGH,
            f"Credential Guard missing on {len(cred_guard_gaps)} host(s); LSA RunAsPPL missing on {len(lsa_ppl_gaps)} host(s).",
            {"credential_guard_missing": cred_guard_gaps[:25], "lsa_ppl_missing": lsa_ppl_gaps[:25], "cvss": 7.8, "cwe": "CWE-522"},
            "Enable VBS Credential Guard and LSASS RunAsPPL=1 via GPO/MDM across eligible Windows hosts.",
        )
    if edr_gaps or fw_gaps:
        _emit(
            "TIRNET-EP-002", "Endpoint Protection (Defender/EDR) or Firewall Profile Disabled",
            Severity.HIGH,
            f"Defender/EDR degraded on {len(edr_gaps)} host(s); Windows Firewall profile off on {len(fw_gaps)} host(s).",
            {"edr_gaps": edr_gaps[:25], "firewall_gaps": fw_gaps[:25], "cvss": 7.5, "cwe": "CWE-693"},
            "Enforce Defender/EDR tamper protection and enable Domain/Private/Public Windows Firewall profiles.",
        )
    if ps_gaps or rdp_winrm_gaps or smb_gaps:
        _emit(
            "TIRNET-EP-003", "Endpoint PowerShell / Remote Mgmt / SMB Hardening Gaps",
            Severity.MEDIUM,
            f"PowerShell gaps={len(ps_gaps)}, RDP/WinRM gaps={len(rdp_winrm_gaps)}, SMB gaps={len(smb_gaps)}.",
            {"powershell_gaps": ps_gaps[:20], "rdp_winrm_gaps": rdp_winrm_gaps[:20], "smb_gaps": smb_gaps[:20], "cvss": 6.5, "cwe": "CWE-16"},
            "Disable PowerShell v2, enable ScriptBlock logging/CLM, require RDP NLA, disable WinRM HTTP, and require SMB signing.",
        )
    if local_admin_sprawl:
        _emit(
            "TIRNET-EP-004", "Excessive Local Administrator Membership on Endpoints",
            Severity.HIGH,
            f"{len(local_admin_sprawl)} endpoint(s) grant Local Admin to broad groups or >4 principals.",
            {"hosts": local_admin_sprawl[:25], "cvss": 7.6, "cwe": "CWE-269"},
            "Remove broad groups from local Administrators and enforce LAPS + tiered admin groups.",
        )
    if patch_gaps:
        has_eol = any(p["os_eol"] for p in patch_gaps)
        _emit(
            "TIRNET-EP-005", "Missing Security Updates or EOL Operating System on Endpoints",
            Severity.CRITICAL if has_eol else Severity.HIGH,
            f"{len(patch_gaps)} endpoint(s) have pending security updates or reached End-of-Life.",
            {"hosts": patch_gaps[:25], "cvss": 8.8 if has_eol else 7.4, "cwe": "CWE-1104"},
            "Remediate missing KB security updates and upgrade/isolate EOL operating systems.",
        )

    summary = {
        "endpoints_audited": len(recs),
        "cred_guard_gaps": len(cred_guard_gaps),
        "lsa_ppl_gaps": len(lsa_ppl_gaps),
        "edr_gaps": len(edr_gaps),
        "firewall_gaps": len(fw_gaps),
        "local_admin_sprawl": len(local_admin_sprawl),
        "patch_gaps": len(patch_gaps),
    }
    return findings, summary
