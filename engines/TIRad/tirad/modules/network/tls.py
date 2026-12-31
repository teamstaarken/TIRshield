from __future__ import annotations

"""
TIRad v1.0.0 Read-Only Internal TLS & X.509 Posture Audit (scope-gated).
"""

import socket
import ssl
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from tirad.core.schema import Confidence, EvidenceState, Finding, FindingStatus, Severity
from tirad.core.scope import ScopeEngine, guard_network_target

TLS_PORTS = (443, 636, 3269, 3389, 5986, 8443)
WEAK_CIPHERS = ("RC4", "3DES", "DES", "NULL", "EXPORT", "MD5", "ADH", "AECDH")


def probe_tls_endpoint_live(
    host: str,
    port: int,
    *,
    scope: Optional[ScopeEngine],
    hostname: Optional[str] = None,
    timeout: float = 3.0,
) -> Dict[str, Any]:
    sni = hostname or host
    rec: Dict[str, Any] = {
        "host": host, "hostname": sni, "port": port,
        "reachable": False, "blocked_by_scope": False,
        "protocols_supported": [], "negotiated_cipher": "",
        "cert_expired": False, "self_signed": False,
        "hostname_mismatch": False, "not_after": "",
    }
    validated_ip, dec = guard_network_target(host, scope, caller="tirad.net.tls", require_scope=True)
    if validated_ip is None:
        rec["blocked_by_scope"] = True
        rec["scope_reason"] = dec.reason if dec else "blocked_by_scope"
        return rec

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((validated_ip, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=sni) as tls:
                rec["reachable"] = True
                if tls.version():
                    rec["protocols_supported"].append(tls.version())
                cipher = tls.cipher()
                if cipher:
                    rec["negotiated_cipher"] = cipher[0]
                cert = tls.getpeercert() or {}
                if cert.get("subject") and cert.get("issuer") and cert["subject"] == cert["issuer"]:
                    rec["self_signed"] = True
                not_after = cert.get("notAfter", "")
                rec["not_after"] = not_after
                if not_after:
                    try:
                        exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        rec["cert_expired"] = exp < datetime.now(timezone.utc)
                    except ValueError:
                        pass
    except OSError:
        return rec

    vctx = ssl.create_default_context()
    try:
        with socket.create_connection((validated_ip, port), timeout=timeout) as raw:
            with vctx.wrap_socket(raw, server_hostname=sni):
                pass
    except ssl.SSLCertVerificationError as exc:
        msg = str(exc).lower()
        if "self-signed" in msg or "self signed" in msg:
            rec["self_signed"] = True
        if "hostname" in msg or "mismatch" in msg:
            rec["hostname_mismatch"] = True
        if "expired" in msg:
            rec["cert_expired"] = True
    except OSError:
        pass
    return rec


def evaluate_tls_record(rec: Dict[str, Any]) -> List[Finding]:
    if not rec.get("reachable", True):
        return []
    host = str(rec.get("host") or "unknown")
    hostname = str(rec.get("hostname") or host)
    port = int(rec.get("port") or 443)
    asset = f"tls://{hostname}:{port}"
    zone = str(rec.get("zone") or "")
    protos = [str(p) for p in (rec.get("protocols_supported") or [])]
    cipher = str(rec.get("negotiated_cipher") or "")

    legacy = [
        p for p in protos
        if any(tok in p.upper() for tok in ("TLSV1.0", "TLS 1.0", "TLSV1.1", "TLS 1.1", "SSLV3", "SSLV2", "TLSV1"))
        and "1.2" not in p and "1.3" not in p
    ]
    weak_cipher = any(tok in cipher.upper() for tok in WEAK_CIPHERS)
    weak_key = rec.get("rsa_key_bits") is not None and int(rec["rsa_key_bits"]) < 2048

    issues: List[str] = []
    if legacy:
        issues.append(f"Deprecated TLS protocol(s): {', '.join(legacy)}")
    if weak_cipher:
        issues.append(f"Weak cipher suite: {cipher}")
    if rec.get("cert_expired"):
        issues.append(f"Expired certificate (notAfter={rec.get('not_after')})")
    if rec.get("self_signed"):
        issues.append("Self-signed / untrusted certificate")
    if rec.get("hostname_mismatch"):
        issues.append("Certificate hostname/SAN mismatch")
    if weak_key:
        issues.append(f"Weak key length ({rec.get('rsa_key_bits')} bits < 2048)")

    if issues:
        sev = Severity.HIGH if (legacy or weak_cipher or rec.get("cert_expired") or weak_key) else Severity.MEDIUM
        return [Finding(
            finding_id="TIRNET-TLS-001",
            module="TIRNET-TLS",
            title="Internal TLS/SSL Protocol or Certificate Weakness",
            asset=asset,
            severity=sev,
            confidence=Confidence.HIGH,
            status=FindingStatus.FAIL,
            evidence_state=EvidenceState.OBSERVED,
            zone=zone,
            summary=f"TLS issues on {asset}: {'; '.join(issues)}.",
            evidence={"target_ip": host, "hostname": hostname, "port": port, "protocols_supported": protos, "cipher": cipher, "issues": issues, "cvss": 7.4 if sev == Severity.HIGH else 5.3, "cwe": "CWE-326"},
            remediation="Disable TLS 1.0/1.1 and weak ciphers; deploy internal-CA certificates >= 2048 bits with valid SANs.",
        )]
    return [Finding(
        finding_id="TIRNET-TLS-001",
        module="TIRNET-TLS",
        title="Internal TLS Configuration Meets Baseline",
        asset=asset,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        status=FindingStatus.VERIFIED_PASS,
        evidence_state=EvidenceState.OBSERVED,
        zone=zone,
        summary=f"{asset} negotiates modern TLS with a valid certificate.",
        evidence={"target_ip": host, "hostname": hostname, "port": port, "protocols_supported": protos, "cipher": cipher},
    )]


def audit_internal_tls(
    hosts: List[Dict[str, Any]],
    *,
    scope: Optional[ScopeEngine] = None,
    offline_records: Optional[List[Dict[str, Any]]] = None,
    timeout: float = 3.0,
) -> Tuple[List[Dict[str, Any]], List[Finding]]:
    records: List[Dict[str, Any]] = []
    findings: List[Finding] = []
    if offline_records is not None:
        records = list(offline_records)
    else:
        for h in hosts:
            if h.get("blocked_by_scope"):
                continue
            for p in h.get("open_ports") or []:
                if int(p) in TLS_PORTS:
                    rec = probe_tls_endpoint_live(h["ip"], int(p), scope=scope, hostname=h.get("hostname"), timeout=timeout)
                    if not rec.get("blocked_by_scope"):
                        rec["zone"] = h.get("zone") or ""
                        records.append(rec)
    for r in records:
        findings.extend(evaluate_tls_record(r))
    return records, findings
