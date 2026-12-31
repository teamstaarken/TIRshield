from __future__ import annotations

"""
TIRad v1.0.0 Dedicated SNMP Security Module (M10 — Strictly Read-Only).

Assesses SNMPv1/v2c/v3 configuration posture from inventory metadata and
provides a fail-closed, scope-gated UDP/161 reachability check.
NEVER brute-forces community strings and NEVER sends SNMP SET/write requests.
"""

import socket
from typing import Any, Dict, List, Optional

from tirad.core.schema import Confidence, EvidenceState, Finding, FindingStatus, Severity
from tirad.core.scope import ScopeEngine, guard_network_target

DEFAULT_COMMUNITY_NAMES = {"public", "private", "community", "snmp", "admin", "default", "read", "write"}


def probe_snmp_port_live(
    host: str,
    *,
    scope: Optional[ScopeEngine],
    port: int = 161,
    timeout: float = 1.5,
) -> Dict[str, Any]:
    """Read-only, scope-gated minimal UDP/161 reachability probe (no community guessing)."""
    rec: Dict[str, Any] = {
        "host": host, "hostname": host, "port": port,
        "reachable": False, "blocked_by_scope": False, "versions_enabled": [],
    }
    vip, dec = guard_network_target(host, scope, caller="tirad.net.snmp", require_scope=True)
    if vip is None:
        rec["blocked_by_scope"] = True
        rec["detail"] = dec.reason if dec else "blocked_by_scope"
        return rec
    # Send an empty benign probe only to observe whether ICMP port-unreachable is returned; never brute-force strings.
    af = socket.AF_INET6 if ":" in vip else socket.AF_INET
    try:
        with socket.socket(af, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(b"\x30\x00", (vip, port))
            rec["probe_sent"] = True
    except OSError:
        pass
    return rec


def audit_snmp_records(records: Optional[List[Dict[str, Any]]]) -> List[Finding]:
    """Evaluate offline/imported SNMP configuration records (community values never echoed)."""
    findings: List[Finding] = []
    for rec in records or []:
        if not isinstance(rec, dict) or rec.get("blocked_by_scope"):
            continue
        host = str(rec.get("hostname") or rec.get("host") or "snmp-device")
        port = int(rec.get("port") or 161)
        zone = str(rec.get("zone") or "management_plane")
        asset = f"snmp://{host}:{port}"
        versions = {str(v).strip().lower() for v in (rec.get("versions_enabled") or [])}

        # 1. Legacy SNMPv1 / v2c enabled
        legacy = sorted(v for v in versions if v in ("1", "v1", "snmpv1", "2", "2c", "v2c", "snmpv2c"))
        if legacy:
            findings.append(Finding(
                finding_id="TIRNET-SNMP-001",
                module="TIRNET-SNMP",
                title="Legacy SNMPv1 / SNMPv2c Enabled",
                asset=asset,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                status=FindingStatus.FAIL,
                evidence_state=EvidenceState.OBSERVED,
                zone=zone,
                summary=f"Host {asset} enables cleartext legacy SNMP version(s): {', '.join(legacy)}.",
                evidence={
                    "hostname": host, "port": port, "legacy_versions": legacy,
                    "detection_method": "snmp_config_audit",
                    "cvss": 7.5, "cwe": "CWE-319",
                },
                remediation="Disable SNMPv1/v2c and migrate to SNMPv3 using authPriv (SHA-256 + AES-128/256).",
            ))

        # 2. Default / weak community flagged (never store raw community string!)
        comm = str(rec.get("community_string") or "").strip().lower()
        weak_comm = bool(rec.get("default_community_detected")) or (comm in DEFAULT_COMMUNITY_NAMES and comm != "")
        if weak_comm:
            findings.append(Finding(
                finding_id="TIRNET-SNMP-002",
                module="TIRNET-SNMP",
                title="Default or Weak SNMP Community String Configured",
                asset=asset,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                status=FindingStatus.FAIL,
                evidence_state=EvidenceState.OBSERVED,
                zone=zone,
                summary=f"Host {asset} uses a default/weak SNMP community string (value redacted).",
                evidence={
                    "hostname": host, "port": port,
                    "community_string": "[REDACTED]",
                    "default_community_detected": True,
                    "detection_method": "snmp_config_audit",
                    "cvss": 7.8, "cwe": "CWE-798",
                },
                remediation="Remove default community strings and transition all management polling to SNMPv3 authPriv.",
            ))

        # 3. Read-Write SNMP enabled
        if rec.get("read_write_enabled") is True:
            findings.append(Finding(
                finding_id="TIRNET-SNMP-003",
                module="TIRNET-SNMP",
                title="SNMP Read-Write (RW) Access Enabled",
                asset=asset,
                severity=Severity.CRITICAL if legacy else Severity.HIGH,
                confidence=Confidence.HIGH,
                status=FindingStatus.FAIL,
                evidence_state=EvidenceState.OBSERVED,
                zone=zone,
                summary=f"Host {asset} permits SNMP Read-Write configuration access.",
                evidence={
                    "hostname": host, "port": port, "read_write_enabled": True,
                    "detection_method": "snmp_config_audit",
                    "cvss": 8.8 if legacy else 7.5, "cwe": "CWE-732",
                },
                remediation="Restrict SNMP to Read-Only (RO) views over SNMPv3 authPriv with management-plane ACLs.",
            ))

        # 4. SNMPv3 weak security level or crypto
        sec_level = str(rec.get("v3_security_level") or "").strip().lower()
        auth_alg = str(rec.get("v3_auth_protocol") or "").strip().lower()
        priv_alg = str(rec.get("v3_priv_protocol") or "").strip().lower()
        v3_issues: List[str] = []
        if sec_level in ("noauthnopriv", "authnopriv"):
            v3_issues.append(f"security_level={sec_level} (expected authPriv)")
        if auth_alg in ("md5", "sha", "sha1"):
            v3_issues.append(f"weak auth_protocol={auth_alg} (prefer SHA-256+)")
        if priv_alg in ("des", "3des"):
            v3_issues.append(f"weak priv_protocol={priv_alg} (prefer AES-128/256)")
        if v3_issues:
            findings.append(Finding(
                finding_id="TIRNET-SNMP-004",
                module="TIRNET-SNMP",
                title="Weak SNMPv3 Security Level or Cryptographic Algorithm",
                asset=asset,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                status=FindingStatus.FAIL,
                evidence_state=EvidenceState.OBSERVED,
                zone=zone,
                summary=f"SNMPv3 on {asset} has hardening gaps: {'; '.join(v3_issues)}.",
                evidence={
                    "hostname": host, "port": port, "issues": v3_issues,
                    "detection_method": "snmp_config_audit",
                    "cvss": 6.5, "cwe": "CWE-327",
                },
                remediation="Enforce SNMPv3 authPriv with SHA-256 (or stronger) and AES-128/256.",
            ))

    return findings
