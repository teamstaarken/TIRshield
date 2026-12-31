from __future__ import annotations

"""
TIRad M25 (C1) — Network Protocol Security Intelligence (10 Protocols, Read-Only).

Covers configuration & authorized access posture for:
  RDP, WinRM, SSH, MSSQL, RPC, LDAP, SMB, DNS, HTTP/HTTPS Admin Interfaces, NFS.
Zero exploitation or brute-forcing.
"""

from typing import Any, Dict, List, Tuple

from tirad.core.schema import Confidence, EvidenceState, Finding, FindingStatus, Severity

PROTOCOLS_COVERED = ("rdp", "winrm", "ssh", "mssql", "rpc", "ldap", "smb", "dns", "http_admin", "nfs")


def audit_protocol_intelligence(records: List[Dict[str, Any]]) -> Tuple[List[Finding], Dict[str, Any]]:
    recs = [r for r in (records or []) if isinstance(r, dict)]
    if not recs:
        return [], {"protocols_assessed": 0, "coverage": list(PROTOCOLS_COVERED)}

    findings: List[Finding] = []
    seen_protos: set[str] = set()

    for r in recs:
        proto = str(r.get("protocol") or r.get("service") or "").strip().lower()
        host = str(r.get("hostname") or r.get("host") or "host")
        port = int(r.get("port") or 0)
        zone = str(r.get("zone") or "server_zone")
        asset = f"{proto}://{host}:{port}" if port else f"{proto}://{host}"
        seen_protos.add(proto)

        if proto == "ssh":
            issues = []
            if r.get("ssh_v1_enabled") is True:
                issues.append("SSHv1 enabled")
            if r.get("permit_root_login") is True:
                issues.append("PermitRootLogin enabled")
            if r.get("password_auth_enabled") is True and r.get("mfa_enforced") is False:
                issues.append("Password authentication allowed without MFA")
            if r.get("weak_ciphers_enabled") is True:
                issues.append("Weak SSH ciphers/KEX/MACs enabled")
            if issues:
                findings.append(Finding(
                    finding_id="TIRNET-PROTO-SSH", module="TIRNET-PROTO",
                    title="SSH Service Hardening Weaknesses Detected",
                    asset=asset, severity=Severity.HIGH if r.get("ssh_v1_enabled") or r.get("permit_root_login") else Severity.MEDIUM,
                    confidence=Confidence.HIGH, status=FindingStatus.FAIL,
                    evidence_state=EvidenceState.OBSERVED, zone=zone,
                    summary=f"SSH on {asset}: {'; '.join(issues)}.",
                    evidence={"hostname": host, "port": port, "issues": issues, "cvss": 7.4 if r.get("ssh_v1_enabled") else 5.9, "cwe": "CWE-327"},
                    remediation="Enforce SSHv2 only, key-based auth + MFA, disable root login, and use modern AEAD ciphers.",
                ))

        elif proto == "rpc":
            if r.get("unrestricted_epmap") is True or r.get("sensitive_interfaces_exposed"):
                findings.append(Finding(
                    finding_id="TIRNET-PROTO-RPC", module="TIRNET-PROTO",
                    title="Exposed MSRPC Endpoint Mapper or Sensitive RPC Interfaces",
                    asset=asset, severity=Severity.HIGH, confidence=Confidence.HIGH,
                    status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone=zone,
                    summary=f"RPC service on {asset} exposes unrestricted interfaces across network boundaries.",
                    evidence={"hostname": host, "port": port, "interfaces": list(r.get("sensitive_interfaces_exposed") or [])[:20], "cvss": 7.5, "cwe": "CWE-284"},
                    remediation="Filter TCP/135 and dynamic RPC ports with host/network ACLs and apply RPC interface filters.",
                ))

        elif proto in ("http_admin", "http", "https"):
            is_admin = bool(r.get("admin_interface")) or proto == "http_admin"
            if is_admin and (r.get("cleartext_http") is True or r.get("mfa_enforced") is False or r.get("default_creds_flagged") is True):
                findings.append(Finding(
                    finding_id="TIRNET-PROTO-ADMIN", module="TIRNET-PROTO",
                    title="Administrative HTTP/HTTPS Management Interface Exposure",
                    asset=asset, severity=Severity.HIGH, confidence=Confidence.HIGH,
                    status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone=zone,
                    summary=f"Admin UI on {asset} lacks HTTPS, MFA, or default-credential hardening.",
                    evidence={"hostname": host, "port": port, "cleartext_http": r.get("cleartext_http"), "mfa_enforced": r.get("mfa_enforced"), "cvss": 8.0, "cwe": "CWE-306"},
                    remediation="Restrict admin interfaces to management VLAN/PAWs, enforce HTTPS + TLS 1.2+ and MFA.",
                ))

        elif proto == "nfs":
            bad_exports = [
                ex for ex in (r.get("exports") or [])
                if isinstance(ex, dict) and (ex.get("world_accessible") or ex.get("no_root_squash"))
            ]
            if bad_exports:
                findings.append(Finding(
                    finding_id="TIRNET-PROTO-NFS", module="TIRNET-PROTO",
                    title="Insecure NFS Exports (World-Accessible or no_root_squash)",
                    asset=asset, severity=Severity.HIGH, confidence=Confidence.HIGH,
                    status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone=zone,
                    summary=f"{len(bad_exports)} NFS export(s) on {asset} permit broad access or disable root_squash.",
                    evidence={"hostname": host, "port": port, "exports": bad_exports[:20], "cvss": 8.1, "cwe": "CWE-732"},
                    remediation="Restrict NFS exports to explicit client CIDRs, enable root_squash, and require Kerberos (sec=krb5p).",
                ))

    return findings, {"protocols_assessed": len(seen_protos), "records_reviewed": len(recs), "protocols_seen": sorted(seen_protos)}
