from __future__ import annotations

"""
TIRad v1.0.0 Scope-Gated Internal Network Discovery & Zone Classification.
"""

import ipaddress
import re
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from tirad.core.schema import Confidence, EvidenceState, Finding, FindingStatus, Severity
from tirad.core.scope import ScopeEngine, guard_network_target

DEFAULT_PORTS: Dict[int, str] = {
    53: "dns",
    80: "http",
    88: "kerberos",
    135: "msrpc",
    139: "netbios-ssn",
    389: "ldap",
    443: "https",
    445: "smb",
    636: "ldaps",
    1433: "mssql",
    3268: "ldap-gc",
    3269: "ldaps-gc",
    3389: "rdp",
    5985: "winrm-http",
    5986: "winrm-https",
}


def expand_target_specs(specs: List[str], max_hosts: int = 1024) -> List[str]:
    targets: List[str] = []
    seen: set[str] = set()
    for raw in specs:
        item = str(raw or "").strip()
        if not item:
            continue
        if "/" in item:
            try:
                net = ipaddress.ip_network(item, strict=False)
                hosts_iter = net.hosts() if net.num_addresses > 2 else [net.network_address]
                for addr in hosts_iter:
                    s = str(addr)
                    if s not in seen:
                        seen.add(s)
                        targets.append(s)
                        if len(targets) >= max_hosts:
                            return targets
                continue
            except ValueError:
                pass
        if item not in seen:
            seen.add(item)
            targets.append(item)
            if len(targets) >= max_hosts:
                return targets
    return targets


def _probe_tcp_port(validated_ip: str, port: int, timeout: float = 1.2) -> Optional[Dict[str, Any]]:
    service = DEFAULT_PORTS.get(port, f"tcp/{port}")
    try:
        with socket.create_connection((validated_ip, port), timeout=timeout) as sock:
            sock.settimeout(min(timeout, 0.8))
            banner = ""
            if port in (80, 5985):
                try:
                    sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {validated_ip}\r\n\r\n".encode("ascii"))
                    banner = sock.recv(512).decode("utf-8", errors="replace").splitlines()[0][:140]
                except OSError:
                    banner = ""
            else:
                try:
                    raw = sock.recv(256)
                    if raw:
                        banner = raw.decode("utf-8", errors="replace").strip()[:140]
                except OSError:
                    banner = ""
            return {"port": port, "protocol": "tcp", "service": service, "banner": banner}
    except OSError:
        return None


def classify_asset(open_ports: List[int], hostname: str = "", zone_hint: str = "") -> Tuple[str, str, str, str]:
    """Infer (os_guess, role, criticality, zone) from service profile and hints."""
    pset = set(open_ports)
    h_low = hostname.lower()
    short_host = h_low.split(".", 1)[0]
    z_low = zone_hint.strip().lower()
    if 88 in pset and ({389, 636, 3268} & pset):
        return "Windows Server", "Domain Controller", "Critical", z_low or "tier0"
    if re.search(r"(?:^|[-_])(ca\d*|pki|adcs)(?:[-_]|$)", short_host) and ({135, 443, 445} & pset):
        return "Windows Server", "Enterprise CA / PKI", "Critical", z_low or "tier0"
    if any(k in h_low for k in ("bkp", "backup", "veeam", "commvault", "rubrik")):
        return "Windows / Linux Server", "Backup Infrastructure", "Critical", z_low or "backup"
    if any(k in h_low for k in ("esxi", "vcenter", "hyperv", "hv0", "proxmox")):
        return "Hypervisor / Virtualization", "Virtualization Host / Mgmt", "Critical", z_low or "virtualization"
    if any(k in h_low for k in ("erp", "sap")):
        return "Enterprise Server", "ERP Application Server", "Critical", z_low or "erp"
    if any(k in h_low for k in ("fin", "treasury", "payroll")):
        return "Enterprise Server", "Finance Application Server", "Critical", z_low or "finance"
    if 1433 in pset or 5432 in pset or 1521 in pset or 3306 in pset or any(k in h_low for k in ("sql", "db0", "oracle", "postgres")):
        return "Database Server", "Database Server", "Critical", z_low or "database"
    if 445 in pset and ({135, 3389, 5985, 5986} & pset):
        role = "File / Application Server" if any(k in h_low for k in ("srv", "fs", "app", "mgmt")) or ({5985, 5986} & pset) else "Windows Host"
        crit = "High" if "Server" in role else "Medium"
        zone = z_low or ("management_plane" if "mgmt" in h_low or "jump" in h_low else "server_zone")
        return "Windows", role, crit, zone
    if 445 in pset or 3389 in pset:
        return "Windows", "Windows Workstation / Server", "Medium", z_low or "corp_user"
    if {80, 443} & pset:
        return "Network / Linux / Web", "Internal Web / Service Host", "Medium", z_low or "dmz"
    return "Unknown", "Internal Network Host", "Low", z_low or "corp_user"


def discover_host(
    target: str,
    *,
    scope: Optional[ScopeEngine],
    ports: Optional[List[int]] = None,
    timeout: float = 1.2,
) -> Dict[str, Any]:
    """Perform fail-closed, scope-validated TCP discovery on one host."""
    validated_ip, decision = guard_network_target(target, scope, caller="tirad.net.discovery", require_scope=True)
    if validated_ip is None:
        return {
            "ip": target,
            "hostname": target,
            "reachable": False,
            "blocked_by_scope": True,
            "scope_reason": decision.reason if decision else "blocked_by_scope",
            "open_ports": [],
            "services": [],
            "os_guess": "Unknown",
            "role": "Blocked (Out of Scope)",
            "criticality": "Info",
            "zone": "excluded",
            "discovered_utc": datetime.now(timezone.utc).isoformat(),
        }

    scan_ports = ports or sorted(DEFAULT_PORTS.keys())
    hostname = target
    try:
        rdns = socket.gethostbyaddr(validated_ip)[0]
        if rdns:
            hostname = rdns
    except OSError:
        hostname = target

    services: List[Dict[str, Any]] = []
    for port in scan_ports:
        res = _probe_tcp_port(validated_ip, int(port), timeout=timeout)
        if res:
            services.append(res)

    open_ports = [int(s["port"]) for s in services]
    os_guess, role, crit, zone = classify_asset(open_ports, hostname)
    return {
        "ip": validated_ip,
        "hostname": hostname,
        "reachable": bool(services),
        "blocked_by_scope": False,
        "open_ports": open_ports,
        "services": services,
        "os_guess": os_guess,
        "role": role,
        "criticality": crit,
        "zone": zone,
        "discovered_utc": datetime.now(timezone.utc).isoformat(),
    }


def discover_internal_assets(
    target_specs: List[str],
    *,
    scope: Optional[ScopeEngine] = None,
    ports: Optional[List[int]] = None,
    timeout: float = 1.2,
    max_workers: int = 16,
    max_hosts: int = 1024,
    offline_assets: Optional[List[Dict[str, Any]]] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Finding]]:
    """
    Discover assets offline or live (scope-gated). Returns (assets, blocked, findings).
    Excluded snapshot hosts are preserved as flagged metadata so fallback probes never touch them.
    """
    blocked: List[Dict[str, Any]] = []
    assets: List[Dict[str, Any]] = []

    if offline_assets is not None:
        for rec in offline_assets:
            if not isinstance(rec, dict):
                continue
            ip_val = str(rec.get("ip") or "")
            hn_val = str(rec.get("hostname") or ip_val)
            is_blocked = False
            if scope is not None:
                ip_dec = scope.evaluate(ip_val, caller="tirad.net.snapshot_guard") if ip_val else None
                hn_dec = scope.evaluate(hn_val, caller="tirad.net.snapshot_guard") if hn_val else None
                hn_explicitly_denied = bool(hn_dec and not hn_dec.allowed and "exclusion" in hn_dec.reason)
                ip_ok = (ip_dec is None) or ip_dec.allowed
                hn_ok = (not hn_explicitly_denied) and (ip_val != "" or (hn_dec is not None and hn_dec.allowed))
                if not (ip_ok and hn_ok):
                    is_blocked = True
                    blocked.append({"target": ip_val or hn_val, "reason": "excluded_snapshot_target"})

            open_ports = [int(s["port"]) for s in (rec.get("services") or []) if isinstance(s, dict) and "port" in s]
            if not open_ports and rec.get("open_ports"):
                open_ports = [int(p) for p in rec["open_ports"]]
            os_guess, role, crit, zone = classify_asset(open_ports, hn_val, str(rec.get("zone") or ""))
            assets.append({
                "ip": ip_val,
                "hostname": hn_val,
                "reachable": bool(rec.get("reachable", True)) and not is_blocked,
                "blocked_by_scope": is_blocked,
                "open_ports": open_ports,
                "services": rec.get("services") or [
                    {"port": p, "protocol": "tcp", "service": DEFAULT_PORTS.get(p, f"tcp/{p}"), "banner": ""}
                    for p in open_ports
                ],
                "os_guess": str(rec.get("os_guess") or os_guess),
                "role": str(rec.get("role") or role),
                "criticality": str(rec.get("criticality") or crit),
                "zone": str(rec.get("zone") or zone),
                "discovered_utc": str(rec.get("discovered_utc") or datetime.now(timezone.utc).isoformat()),
            })
    else:
        expanded = expand_target_specs(target_specs, max_hosts=max_hosts)
        if scope is None:
            blocked = [{"target": t, "reason": "scope_required_but_missing"} for t in expanded]
            permitted: List[str] = []
        else:
            permitted, blocked = scope.filter_targets(expanded, max_hosts=max_hosts, caller="tirad.net.discovery")
        with ThreadPoolExecutor(max_workers=max(1, min(max_workers, 64))) as pool:
            futs = {pool.submit(discover_host, t, scope=scope, ports=ports, timeout=timeout): t for t in permitted}
            for fut in as_completed(futs):
                try:
                    assets.append(fut.result())
                except Exception as exc:
                    t = futs[fut]
                    assets.append({"ip": t, "hostname": t, "reachable": False, "open_ports": [], "services": [], "error": str(exc)})
        assets.sort(key=lambda a: a.get("ip", ""))

    reachable = [a for a in assets if a.get("reachable")]
    dcs = [a["hostname"] for a in reachable if a.get("role") == "Domain Controller"]
    findings: List[Finding] = []
    if blocked:
        findings.append(Finding(
            finding_id="TIRNET-SCOPE-001",
            module="TIRNET-SCOPE",
            title="Out-of-Scope Targets Blocked by Centralized Scope Engine",
            asset="scope-guardrail",
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            status=FindingStatus.BLOCKED_BY_SCOPE,
            evidence_state=EvidenceState.OBSERVED,
            summary=f"Blocked {len(blocked)} target(s) prior to any network probe.",
            evidence={"blocked_count": len(blocked), "blocked_sample": blocked[:25]},
        ))

    findings.append(Finding(
        finding_id="TIRNET-DISC-001",
        module="TIRNET-DISC",
        title="Internal Network Asset & Service Inventory",
        asset=", ".join(target_specs[:5]) if target_specs else "internal-network",
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        status=FindingStatus.OBSERVATION,
        evidence_state=EvidenceState.OBSERVED,
        summary=(
            f"Discovered {len(reachable)} reachable host(s) out of {len(assets)} record(s) "
            f"({len(dcs)} Domain Controller(s), {sum(len(a.get('open_ports', [])) for a in reachable)} exposed port(s))."
        ),
        evidence={
            "total_records": len(assets),
            "reachable_hosts": len(reachable),
            "blocked_hosts": len(blocked),
            "domain_controllers": dcs,
            "detection_method": "offline_inventory" if offline_assets is not None else "tcp_connect_scope_gated",
        },
        remediation="Verify all discovered services, Domain Controllers, and zones against the approved asset inventory.",
    ))
    return assets, blocked, findings
