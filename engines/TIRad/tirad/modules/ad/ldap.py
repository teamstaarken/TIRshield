from __future__ import annotations

"""
TIRad v1.0.0 Scope-Gated Read-Only LDAP / LDAPS Posture Assessment.
"""

import socket
import ssl
from typing import Any, Dict, List, Optional

from tirad.core.schema import Confidence, EvidenceState, Finding, FindingStatus, Severity
from tirad.core.scope import ScopeEngine, guard_network_target

LDAP_ANON_BIND_REQ = b"\x30\x0c\x02\x01\x01\x60\x07\x02\x01\x03\x04\x00\x80\x00"


def probe_ldap_dc_live(
    dc_host: str,
    *,
    scope: Optional[ScopeEngine],
    timeout: float = 2.5,
) -> Dict[str, Any]:
    rec: Dict[str, Any] = {
        "host": dc_host, "hostname": dc_host,
        "ldap_389_open": False, "ldaps_636_open": False,
        "anonymous_bind_allowed": False, "ldaps_cert_valid": None,
        "ldap_signing_required": None, "channel_binding_enforced": None,
        "simple_bind_cleartext_allowed": None, "blocked_by_scope": False,
    }
    vip, dec = guard_network_target(dc_host, scope, caller="tirad.ad.ldap", require_scope=True)
    if vip is None:
        rec["blocked_by_scope"] = True
        rec["scope_reason"] = dec.reason if dec else "blocked_by_scope"
        return rec

    try:
        with socket.create_connection((vip, 389), timeout=timeout) as sock:
            sock.settimeout(timeout)
            rec["ldap_389_open"] = True
            sock.sendall(LDAP_ANON_BIND_REQ)
            resp = sock.recv(512)
            if b"\x61" in resp and b"\x0a\x01\x00" in resp:
                rec["anonymous_bind_allowed"] = True
    except OSError:
        pass

    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((vip, 636), timeout=timeout) as raw:
            rec["ldaps_636_open"] = True
            with ctx.wrap_socket(raw, server_hostname=dc_host):
                rec["ldaps_cert_valid"] = True
    except ssl.SSLCertVerificationError:
        rec["ldaps_636_open"] = True
        rec["ldaps_cert_valid"] = False
    except OSError:
        pass
    return rec


def evaluate_ldap_records(records: List[Dict[str, Any]]) -> List[Finding]:
    findings: List[Finding] = []
    for rec in records or []:
        if not isinstance(rec, dict) or rec.get("blocked_by_scope"):
            continue
        host = str(rec.get("hostname") or rec.get("host") or "domain-controller")
        if rec.get("anonymous_bind_allowed") is True:
            findings.append(Finding(
                finding_id="TIRAD-LDAP-001", module="TIRAD-LDAP",
                title="Anonymous LDAP Directory Access Permitted",
                asset=f"ldap://{host}:389", severity=Severity.MEDIUM, confidence=Confidence.HIGH,
                status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
                summary=f"Domain Controller '{host}' accepts anonymous LDAP binds.",
                evidence={"hostname": host, "port": 389, "anonymous_bind_allowed": True, "cvss": 5.3, "cwe": "CWE-287"},
                remediation="Disable anonymous LDAP operations via dSHeuristics.",
            ))
        if rec.get("ldap_signing_required") is False:
            findings.append(Finding(
                finding_id="TIRAD-LDAP-002", module="TIRAD-LDAP",
                title="LDAP Server Signing Not Required on Domain Controller",
                asset=f"ldap://{host}:389", severity=Severity.HIGH, confidence=Confidence.HIGH,
                status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
                summary=f"Domain Controller '{host}' does not enforce LDAPServerIntegrity=2.",
                evidence={"hostname": host, "port": 389, "expected_config": "LDAPServerIntegrity=2", "actual_config": "ldap_signing_required=False", "cvss": 8.1, "cwe": "CWE-345"},
                remediation="Set 'Domain controller: LDAP server signing requirements' to 'Require signing'.",
            ))
        if rec.get("channel_binding_enforced") is False:
            findings.append(Finding(
                finding_id="TIRAD-LDAP-003", module="TIRAD-LDAP",
                title="LDAP Channel Binding (CBT) Not Enforced on Domain Controller",
                asset=f"ldaps://{host}:636", severity=Severity.HIGH, confidence=Confidence.HIGH,
                status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
                summary=f"Domain Controller '{host}' does not enforce LdapEnforceChannelBinding=2.",
                evidence={"hostname": host, "port": 636, "expected_config": "LdapEnforceChannelBinding=2", "actual_config": "channel_binding_enforced=False", "cvss": 7.5, "cwe": "CWE-290"},
                remediation="Set LdapEnforceChannelBinding=2 after auditing Event IDs 3039-3041.",
            ))
        if rec.get("simple_bind_cleartext_allowed") is True or (rec.get("ldap_389_open") and rec.get("ldaps_636_open") is False):
            findings.append(Finding(
                finding_id="TIRAD-LDAP-004", module="TIRAD-LDAP",
                title="Cleartext LDAP Simple Bind Permitted or LDAPS Unavailable",
                asset=f"ldap://{host}:389", severity=Severity.HIGH, confidence=Confidence.HIGH,
                status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
                summary=f"Domain Controller '{host}' permits cleartext simple binds or lacks LDAPS (636).",
                evidence={"hostname": host, "ldap_389_open": rec.get("ldap_389_open"), "ldaps_636_open": rec.get("ldaps_636_open"), "simple_bind_cleartext_allowed": rec.get("simple_bind_cleartext_allowed"), "cvss": 7.5, "cwe": "CWE-319"},
                remediation="Deploy valid DC certificates for LDAPS (636) and retire cleartext simple binds (Event ID 2889).",
            ))
        if rec.get("ldaps_636_open") and rec.get("ldaps_cert_valid") is False:
            findings.append(Finding(
                finding_id="TIRAD-LDAP-005", module="TIRAD-LDAP",
                title="LDAPS Certificate Validation Failure",
                asset=f"ldaps://{host}:636", severity=Severity.MEDIUM, confidence=Confidence.HIGH,
                status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
                summary=f"LDAPS endpoint on '{host}:636' presented an invalid or untrusted certificate.",
                evidence={"hostname": host, "port": 636, "ldaps_cert_valid": False, "cvss": 5.3, "cwe": "CWE-295"},
                remediation="Issue a valid Domain Controller Authentication certificate with matching DNS SANs.",
            ))
    return findings
