from __future__ import annotations

"""
TIRad v1.0.0 Read-Only SMB Security Assessment (scope-gated, zero auth/exploit).
"""

import socket
import struct
from typing import Any, Dict, List, Optional, Tuple

from tirad.core.schema import Confidence, EvidenceState, Finding, FindingStatus, Severity
from tirad.core.scope import ScopeEngine, guard_network_target

SMB2_DIALECTS = {
    0x0202: "SMB 2.0.2",
    0x0210: "SMB 2.1",
    0x0300: "SMB 3.0",
    0x0302: "SMB 3.0.2",
    0x0311: "SMB 3.1.1",
}


def _build_smbv1_negotiate() -> bytes:
    dialect = b"\x02NT LM 0.12\x00"
    hdr = b"\xffSMB\x72" + b"\x00" * 4 + b"\x18" + struct.pack("<H", 0xC853) + b"\x00" * 12 + struct.pack("<HHHH", 0, 0xFEFF, 0, 0)
    pkt = hdr + b"\x00" + struct.pack("<H", len(dialect)) + dialect
    return b"\x00" + struct.pack(">I", len(pkt))[1:] + pkt


def _build_smb2_negotiate() -> bytes:
    dialects = [0x0202, 0x0210, 0x0300, 0x0302, 0x0311]
    hdr = b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ16s", 64, 0, 0, 0, 1, 0, 0, 0, 0xFEFF, 0, 0, b"\x00" * 16)
    body = struct.pack("<HHHI16sII", 36, len(dialects), 1, 0, b"\x11" * 16, 0x00000040, 0)
    body += b"".join(struct.pack("<H", d) for d in dialects)
    pkt = hdr + body
    return b"\x00" + struct.pack(">I", len(pkt))[1:] + pkt


def probe_smb_host_live(
    host: str,
    *,
    scope: Optional[ScopeEngine],
    port: int = 445,
    timeout: float = 2.5,
) -> Dict[str, Any]:
    info: Dict[str, Any] = {
        "host": host,
        "port": port,
        "reachable": False,
        "blocked_by_scope": False,
        "smbv1_supported": False,
        "smb_dialect": "unknown",
        "signing_enabled": None,
        "signing_required": None,
        "encryption_supported": None,
    }
    validated_ip, dec = guard_network_target(host, scope, caller="tirad.net.smb", require_scope=True)
    if validated_ip is None:
        info["blocked_by_scope"] = True
        info["scope_reason"] = dec.reason if dec else "blocked_by_scope"
        return info

    try:
        with socket.create_connection((validated_ip, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(_build_smbv1_negotiate())
            resp = sock.recv(1024)
            if len(resp) >= 8:
                info["reachable"] = True
                info["smbv1_supported"] = resp[4:8] == b"\xffSMB"
    except OSError:
        return info

    try:
        with socket.create_connection((validated_ip, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(_build_smb2_negotiate())
            resp = sock.recv(2048)
            if len(resp) >= 92 and resp[4:8] == b"\xfeSMB":
                info["reachable"] = True
                sec_mode = struct.unpack_from("<H", resp, 4 + 64 + 2)[0]
                dialect = struct.unpack_from("<H", resp, 4 + 64 + 4)[0]
                caps = struct.unpack_from("<I", resp, 4 + 64 + 24)[0]
                info["signing_enabled"] = bool(sec_mode & 0x0001)
                info["signing_required"] = bool(sec_mode & 0x0002)
                info["smb_dialect"] = SMB2_DIALECTS.get(dialect, f"0x{dialect:04x}")
                info["encryption_supported"] = bool(caps & 0x00000040) or dialect >= 0x0300
    except (OSError, struct.error):
        pass
    return info


def evaluate_smb_record(record: Dict[str, Any]) -> List[Finding]:
    findings: List[Finding] = []
    host = str(record.get("host") or record.get("ip") or "unknown")
    hostname = str(record.get("hostname") or host)
    port = int(record.get("port") or 445)
    zone = str(record.get("zone") or "")
    asset = f"{hostname} ({host}:{port})"

    if not record.get("reachable", True):
        return findings

    if record.get("signing_required") is False:
        findings.append(Finding(
            finding_id="TIRNET-SMB-001",
            module="TIRNET-SMB",
            title="SMB Message Signing Not Required",
            asset=asset,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            status=FindingStatus.FAIL,
            evidence_state=EvidenceState.OBSERVED,
            zone=zone,
            summary=f"SMB on {asset} does not require message signing ({record.get('smb_dialect', 'SMB2+')}).",
            evidence={
                "target_ip": host, "hostname": hostname, "port": port,
                "smb_dialect": record.get("smb_dialect"),
                "signing_enabled": record.get("signing_enabled"),
                "signing_required": False,
                "expected_config": "signing_required=True",
                "actual_config": "signing_required=False",
                "detection_method": "smb2_negotiate_protocol",
                "cvss": 7.5, "cwe": "CWE-345",
            },
            remediation="Enforce GPO 'Microsoft network server: Digitally sign communications (always)'.",
        ))
    elif record.get("signing_required") is True:
        findings.append(Finding(
            finding_id="TIRNET-SMB-001",
            module="TIRNET-SMB",
            title="SMB Message Signing Enforced",
            asset=asset,
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            status=FindingStatus.VERIFIED_PASS,
            evidence_state=EvidenceState.OBSERVED,
            zone=zone,
            summary=f"SMB signing is enforced on {asset}.",
            evidence={"target_ip": host, "hostname": hostname, "port": port, "signing_required": True, "detection_method": "smb2_negotiate_protocol"},
        ))

    if record.get("smbv1_supported") is True:
        findings.append(Finding(
            finding_id="TIRNET-SMB-002",
            module="TIRNET-SMB",
            title="Legacy SMBv1 Protocol Enabled",
            asset=asset,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            status=FindingStatus.FAIL,
            evidence_state=EvidenceState.OBSERVED,
            zone=zone,
            summary=f"Host {asset} negotiates deprecated SMBv1.",
            evidence={"target_ip": host, "hostname": hostname, "port": port, "smbv1_supported": True, "cvss": 8.1, "cwe": "CWE-327", "detection_method": "smbv1_negotiate_protocol"},
            remediation="Disable SMBv1 (Set-SmbServerConfiguration -EnableSMB1Protocol $false) and remove FS-SMB1.",
        ))

    if record.get("encryption_supported") is False:
        findings.append(Finding(
            finding_id="TIRNET-SMB-003",
            module="TIRNET-SMB",
            title="SMB Encryption Not Supported or Disabled",
            asset=asset,
            severity=Severity.MEDIUM,
            confidence=Confidence.MEDIUM,
            status=FindingStatus.FAIL,
            evidence_state=EvidenceState.OBSERVED,
            zone=zone,
            summary=f"SMB on {asset} does not advertise SMB 3.x encryption.",
            evidence={"target_ip": host, "hostname": hostname, "port": port, "encryption_supported": False, "smb_dialect": record.get("smb_dialect"), "cvss": 5.3, "cwe": "CWE-319"},
            remediation="Upgrade to SMB 3.0+ and enable EncryptData on sensitive shares.",
        ))

    if record.get("guest_access") is True or record.get("null_session_allowed") is True:
        findings.append(Finding(
            finding_id="TIRNET-SMB-004",
            module="TIRNET-SMB",
            title="SMB Guest or Anonymous Null Session Permitted",
            asset=asset,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            status=FindingStatus.FAIL,
            evidence_state=EvidenceState.OBSERVED,
            zone=zone,
            summary=f"SMB on {asset} permits unauthenticated guest or null-session access.",
            evidence={"target_ip": host, "hostname": hostname, "port": port, "guest_access": record.get("guest_access"), "null_session_allowed": record.get("null_session_allowed"), "cvss": 7.5, "cwe": "CWE-287"},
            remediation="Disable Guest/insecure guest logons and set RestrictAnonymous=1, RestrictAnonymousSAM=1.",
        ))

    risky_shares = [
        sh for sh in (record.get("shares") or [])
        if isinstance(sh, dict)
        and any(p in str(sh.get("principal", "")).lower() for p in ("everyone", "anonymous", "authenticated users", "domain users"))
        and any(r in str(sh.get("permissions", "")).lower() for r in ("write", "full", "change", "modify"))
    ]
    if risky_shares:
        findings.append(Finding(
            finding_id="TIRNET-SMB-005",
            module="TIRNET-SMB",
            title="Overly Permissive SMB Share Write Permissions",
            asset=asset,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            status=FindingStatus.FAIL,
            evidence_state=EvidenceState.OBSERVED,
            zone=zone,
            summary=f"{len(risky_shares)} SMB share(s) on {asset} grant broad Write/Full permissions.",
            evidence={"target_ip": host, "hostname": hostname, "risky_shares": risky_shares[:20], "cvss": 7.3, "cwe": "CWE-732"},
            remediation="Restrict Share and NTFS ACLs to least-privilege groups.",
        ))

    return findings


def audit_smb_hosts(
    hosts: List[Dict[str, Any]],
    *,
    scope: Optional[ScopeEngine] = None,
    offline_records: Optional[List[Dict[str, Any]]] = None,
    timeout: float = 2.5,
) -> Tuple[List[Dict[str, Any]], List[Finding]]:
    records: List[Dict[str, Any]] = []
    findings: List[Finding] = []
    if offline_records is not None:
        records = list(offline_records)
    else:
        for h in hosts:
            if h.get("blocked_by_scope") or 445 not in (h.get("open_ports") or []):
                continue
            target_ip = str(h.get("ip") or "")
            rec = probe_smb_host_live(target_ip, scope=scope, port=445, timeout=timeout)
            if rec.get("blocked_by_scope"):
                continue
            rec["hostname"] = h.get("hostname") or target_ip
            rec["zone"] = h.get("zone") or ""
            records.append(rec)
    for rec in records:
        findings.extend(evaluate_smb_record(rec))
    return records, findings
