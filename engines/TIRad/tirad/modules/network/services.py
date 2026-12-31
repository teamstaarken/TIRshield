from __future__ import annotations

"""
TIRad v1.0.0 Scope-Gated Read-Only Service Probes (RDP NLA, MSSQL, WinRM, DNS).
"""

import socket
import struct
from typing import Any, Dict, List, Optional

from tirad.core.schema import Confidence, EvidenceState, Finding, FindingStatus, Severity
from tirad.core.scope import ScopeEngine, guard_network_target


def probe_rdp_nla_live(host: str, *, scope: Optional[ScopeEngine], port: int = 3389, hostname: str = "", timeout: float = 2.5) -> Dict[str, Any]:
    rec: Dict[str, Any] = {"service": "rdp", "host": host, "hostname": hostname or host, "port": port, "reachable": False, "blocked_by_scope": False, "nla_required": None}
    vip, dec = guard_network_target(host, scope, caller="tirad.net.rdp", require_scope=True)
    if vip is None:
        rec["blocked_by_scope"] = True
        rec["detail"] = dec.reason if dec else "blocked_by_scope"
        return rec
    cookie = b"Cookie: mstshash=audit\r\n"
    neg_req = struct.pack("<BBHI", 0x01, 0x00, 0x0008, 0x00000000)
    x224 = bytes([6 + len(cookie) + len(neg_req), 0xE0, 0, 0, 0, 0, 0]) + cookie + neg_req
    tpkt = struct.pack(">BBH", 0x03, 0x00, 4 + len(x224)) + x224
    try:
        with socket.create_connection((vip, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(tpkt)
            resp = sock.recv(512)
            if len(resp) >= 11 and resp[0] == 0x03:
                rec["reachable"] = True
                if len(resp) >= 19:
                    neg_type = resp[11]
                    neg_val = struct.unpack_from("<I", resp, 15)[0]
                    if neg_type == 0x03 and neg_val in (0x05, 0x06):
                        rec["nla_required"] = True
                    elif neg_type == 0x02:
                        rec["nla_required"] = bool(neg_val & 0x02)
                    else:
                        rec["nla_required"] = False
                else:
                    rec["nla_required"] = False
    except OSError:
        pass
    return rec


def probe_mssql_prelogin_live(host: str, *, scope: Optional[ScopeEngine], port: int = 1433, hostname: str = "", timeout: float = 2.5) -> Dict[str, Any]:
    rec: Dict[str, Any] = {"service": "mssql", "host": host, "hostname": hostname or host, "port": port, "reachable": False, "blocked_by_scope": False, "force_encryption": None}
    vip, dec = guard_network_target(host, scope, caller="tirad.net.mssql", require_scope=True)
    if vip is None:
        rec["blocked_by_scope"] = True
        rec["detail"] = dec.reason if dec else "blocked_by_scope"
        return rec
    opt_table = struct.pack(">BHH", 0x00, 11, 6) + struct.pack(">BHH", 0x01, 17, 1) + b"\xff"
    payload = opt_table + b"\x0f\x00\x00\x00\x00\x00\x00"
    pkt = struct.pack(">BBHHBB", 0x12, 0x01, 8 + len(payload), 0, 0, 0) + payload
    try:
        with socket.create_connection((vip, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(pkt)
            resp = sock.recv(1024)
            if len(resp) >= 14 and resp[0] == 0x04:
                rec["reachable"] = True
                body = resp[8:]
                pos = 0
                while pos < len(body) and body[pos] != 0xFF and pos + 5 <= len(body):
                    tok = body[pos]
                    off, length = struct.unpack_from(">HH", body, pos + 1)
                    if tok == 0x01 and length >= 1 and off < len(body):
                        rec["force_encryption"] = body[off] in (0x01, 0x03)
                        break
                    pos += 5
    except OSError:
        pass
    return rec


def probe_winrm_live(host: str, *, scope: Optional[ScopeEngine], port: int = 5985, hostname: str = "", timeout: float = 2.5) -> Dict[str, Any]:
    rec: Dict[str, Any] = {"service": "winrm", "host": host, "hostname": hostname or host, "port": port, "reachable": False, "blocked_by_scope": False, "http_enabled": False, "basic_auth": False}
    vip, dec = guard_network_target(host, scope, caller="tirad.net.winrm", require_scope=True)
    if vip is None:
        rec["blocked_by_scope"] = True
        rec["detail"] = dec.reason if dec else "blocked_by_scope"
        return rec
    req = f"POST /wsman HTTP/1.1\r\nHost: {hostname or vip}:{port}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode("ascii")
    try:
        with socket.create_connection((vip, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(req)
            raw = sock.recv(2048).decode("utf-8", errors="replace")
            if raw.startswith("HTTP/"):
                rec["reachable"] = True
                rec["http_enabled"] = port == 5985
                rec["basic_auth"] = any("basic" in ln.lower() for ln in raw.splitlines() if ln.lower().startswith("www-authenticate:"))
    except OSError:
        pass
    return rec


def probe_dns_recursion_live(host: str, *, scope: Optional[ScopeEngine], port: int = 53, hostname: str = "", timeout: float = 2.0) -> Dict[str, Any]:
    rec: Dict[str, Any] = {"service": "dns", "host": host, "hostname": hostname or host, "port": port, "reachable": False, "blocked_by_scope": False, "open_recursion": False}
    vip, dec = guard_network_target(host, scope, caller="tirad.net.dns", require_scope=True)
    if vip is None:
        rec["blocked_by_scope"] = True
        rec["detail"] = dec.reason if dec else "blocked_by_scope"
        return rec
    query = struct.pack(">HHHHHH", 0x1337, 0x0100, 1, 0, 0, 0) + b"\x07example\x03com\x00" + struct.pack(">HH", 1, 1)
    af = socket.AF_INET6 if ":" in vip else socket.AF_INET
    try:
        with socket.socket(af, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(query, (vip, port))
            resp, _ = sock.recvfrom(512)
            if len(resp) >= 12 and struct.unpack_from(">H", resp, 0)[0] == 0x1337:
                rec["reachable"] = True
                rec["open_recursion"] = bool(struct.unpack_from(">H", resp, 2)[0] & 0x0080)
    except OSError:
        pass
    return rec


def probe_discovered_services_live(hosts: List[Dict[str, Any]], *, scope: Optional[ScopeEngine], timeout: float = 2.5) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for h in hosts:
        if h.get("blocked_by_scope"):
            continue
        ip = str(h.get("ip") or "")
        hn = str(h.get("hostname") or ip)
        ports = {int(p) for p in (h.get("open_ports") or [])}
        zone = str(h.get("zone") or "")
        for p, fn in ((3389, probe_rdp_nla_live), (1433, probe_mssql_prelogin_live), (5985, probe_winrm_live), (53, probe_dns_recursion_live)):
            if p in ports and ip:
                res = fn(ip, scope=scope, port=p, hostname=hn, timeout=timeout)
                if res.get("reachable"):
                    res["zone"] = zone
                    out.append(res)
    return out


def evaluate_service_records(records: List[Dict[str, Any]]) -> List[Finding]:
    findings: List[Finding] = []
    for r in records:
        if not isinstance(r, dict) or not r.get("reachable", True):
            continue
        svc = str(r.get("service") or "").lower()
        hn = str(r.get("hostname") or r.get("host") or "host")
        port = int(r.get("port") or 0)
        zone = str(r.get("zone") or "")
        asset = f"{svc}://{hn}:{port}"

        if svc == "rdp" and r.get("nla_required") is False:
            findings.append(Finding(
                finding_id="TIRNET-SVC-001", module="TIRNET-SVC",
                title="RDP Exposed Without Network Level Authentication (NLA)",
                asset=asset, severity=Severity.HIGH, confidence=Confidence.HIGH,
                status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone=zone,
                summary=f"RDP endpoint {asset} does not require NLA prior to session establishment.",
                evidence={"service": "rdp", "hostname": hn, "port": port, "nla_required": False, "cvss": 7.5, "cwe": "CWE-287"},
                remediation="Enforce 'Require user authentication for remote connections by using Network Level Authentication'.",
            ))
        elif svc == "mssql" and r.get("force_encryption") is False:
            findings.append(Finding(
                finding_id="TIRNET-SVC-002", module="TIRNET-SVC",
                title="MSSQL Server Does Not Force TLS Encryption",
                asset=asset, severity=Severity.MEDIUM, confidence=Confidence.HIGH,
                status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone=zone,
                summary=f"MSSQL {asset} accepts unencrypted TDS pre-login negotiation.",
                evidence={"service": "mssql", "hostname": hn, "port": port, "force_encryption": False, "cvss": 5.9, "cwe": "CWE-319"},
                remediation="Enable Force Encryption on SQL Server with a valid enterprise CA certificate.",
            ))
        elif svc == "winrm" and (r.get("http_enabled") or r.get("basic_auth")):
            findings.append(Finding(
                finding_id="TIRNET-SVC-003", module="TIRNET-SVC",
                title="WinRM Exposed Over HTTP or Basic Authentication Enabled",
                asset=asset, severity=Severity.HIGH if r.get("basic_auth") else Severity.MEDIUM, confidence=Confidence.HIGH,
                status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone=zone,
                summary=f"WinRM endpoint {asset} allows HTTP ({r.get('http_enabled')}) / Basic auth ({r.get('basic_auth')}).",
                evidence={"service": "winrm", "hostname": hn, "port": port, "http_enabled": r.get("http_enabled"), "basic_auth": r.get("basic_auth"), "cvss": 7.5 if r.get("basic_auth") else 5.9, "cwe": "CWE-319"},
                remediation="Disable WinRM HTTP (5985) and Basic auth; require HTTPS (5986) with Kerberos and CBT.",
            ))
        elif svc == "dns" and r.get("open_recursion") is True:
            findings.append(Finding(
                finding_id="TIRNET-SVC-004", module="TIRNET-SVC",
                title="DNS Server Permits Open Recursion",
                asset=asset, severity=Severity.MEDIUM, confidence=Confidence.MEDIUM,
                status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone=zone,
                summary=f"DNS endpoint {asset} returned RA=1 for external recursion query.",
                evidence={"service": "dns", "hostname": hn, "port": port, "open_recursion": True, "cvss": 5.3, "cwe": "CWE-400"},
                remediation="Restrict DNS recursion to authorized internal client subnets only.",
            ))
    return findings
