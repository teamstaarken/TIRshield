"""Scope-gated, rate-limited, read-only active discovery primitives (M1).

No raw packet crafting, no exploits, no brute force. Uses standard OS sockets,
read-only TLS handshakes, DNS PTR queries, and HTTP HEAD metadata requests strictly
inside a validated, authorized RoE scope with rate limiting and exclusion checks.
"""

from __future__ import annotations

import ipaddress
import socket
import ssl
import time
from datetime import UTC, datetime

from cryptography import x509

from tirinfra.core.enums import OT_SAFETY_PORTS, ExecutionProfile
from tirinfra.core.models import AssetRecord, ServiceRecord
from tirinfra.core.redaction import redact_text
from tirinfra.core.scope import ScopeValidationResult
from tirinfra.importers.inventory import make_asset_id

DEFAULT_SAFE_PORTS: tuple[int, ...] = (
    21,
    22,
    23,
    25,
    53,
    80,
    110,
    123,
    139,
    143,
    161,
    389,
    443,
    445,
    515,
    554,
    631,
    636,
    902,
    1935,
    2049,
    3260,
    3389,
    4370,
    5000,
    5060,
    5900,
    8000,
    8006,
    8080,
    8443,
    9100,
    10443,
)

PORT_SERVICE_MAP: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    123: "ntp",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    389: "ldap",
    443: "https",
    445: "smb",
    515: "lpd",
    554: "rtsp",
    623: "ipmi",
    631: "ipp",
    636: "ldaps",
    902: "vmware-authd",
    1935: "rtmp",
    2049: "nfs",
    3260: "iscsi",
    3389: "rdp",
    3702: "ws-discovery",
    4370: "zkteco",
    5000: "http-alt",
    5060: "sip",
    5900: "vnc",
    8000: "hikvision-sdk",
    8006: "proxmox",
    8080: "http-proxy",
    8443: "https-alt",
    9100: "jetdirect",
    10443: "ssl-vpn",
    37777: "dahua-dvr",
}


def resolve_ptr(ip: str) -> str:
    """Safe reverse DNS lookup."""
    try:
        hostname, _, _ = socket.gethostbyaddr(ip)
        return hostname
    except (OSError, socket.herror):
        return ""


def _inspect_tls_cert(ip: str, port: int, timeout: float) -> dict[str, object]:
    """Read-only TLS handshake to extract version, cipher, and certificate metadata."""
    info: dict[str, object] = {}
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # Audit mode: inspect invalid/self-signed certs too
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=ip) as tls_sock:
                info["tls_enabled"] = True
                info["tls_version"] = tls_sock.version() or ""
                cipher = tls_sock.cipher()
                info["tls_cipher"] = cipher[0] if cipher else ""
                der = tls_sock.getpeercert(binary_form=True)
                if der:
                    cert = x509.load_der_x509_certificate(der)
                    info["cert_subject"] = cert.subject.rfc4514_string()
                    info["cert_issuer"] = cert.issuer.rfc4514_string()
                    info["cert_not_after"] = cert.not_valid_after_utc.isoformat()
                    info["cert_self_signed"] = cert.subject == cert.issuer
                    pub_key = cert.public_key()
                    info["cert_key_bits"] = getattr(pub_key, "key_size", None)
                    info["cert_expired"] = cert.not_valid_after_utc < datetime.now(UTC)
    except (OSError, ssl.SSLError, ValueError):
        pass
    return info


def _grab_safe_banner(ip: str, port: int, timeout: float) -> tuple[str, dict[str, str], bool | None]:
    """Collect read-only service greeting or HTTP HEAD headers without sending intrusive payloads."""
    headers: dict[str, str] = {}
    auth_required: bool | None = None
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            if port in {80, 8080, 5000, 631, 8000}:
                req = f"HEAD / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: TIRinfra-Audit/1.0\r\n\r\n"
                sock.sendall(req.encode("ascii"))
                raw = sock.recv(2048).decode("utf-8", errors="replace")
                lines = raw.splitlines()
                status_line = lines[0] if lines else ""
                if " 401 " in status_line or " 403 " in status_line:
                    auth_required = True
                for line in lines[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        headers[k.strip().lower()] = redact_text(v.strip())
                return redact_text(headers.get("server", status_line)[:160]), headers, auth_required
            if port in {21, 22, 25}:
                raw = sock.recv(512).decode("utf-8", errors="replace").strip()
                return redact_text(raw[:160]), {}, None
    except OSError:
        return "", {}, None
    return "", headers, auth_required


def expand_target_ips(scope_result: ScopeValidationResult, max_hosts: int = 256) -> list[str]:
    """Enumerate authorized non-excluded IP addresses capped at `max_hosts` for safety."""
    targets: list[str] = []
    seen: set[str] = set()
    for net in scope_result.allowed_networks:
        if net.num_addresses == 1:
            ip = str(net.network_address)
            if ip not in seen and not scope_result.is_excluded(ip):
                targets.append(ip)
                seen.add(ip)
        else:
            iterator = net.hosts() if isinstance(net, ipaddress.IPv4Network) and net.prefixlen <= 30 else iter(net)
            for addr in iterator:
                ip = str(addr)
                if ip not in seen and not scope_result.is_excluded(ip):
                    targets.append(ip)
                    seen.add(ip)
                if len(targets) >= max_hosts:
                    return targets
        if len(targets) >= max_hosts:
            return targets
    return targets


def probe_host_safely(
    engagement_id: str,
    ip: str,
    scope_result: ScopeValidationResult,
    profile: ExecutionProfile,
    ports: list[int] | None = None,
) -> tuple[AssetRecord | None, str]:
    """Perform bounded, read-only TCP connect & metadata collection on one authorized IP."""
    if profile == ExecutionProfile.PASSIVE:
        return None, "Skipped: passive profile forbids active network probes."
    if not scope_result.valid or not scope_result.scope:
        return None, "Skipped: scope is not validated for active execution."
    allowed, _, reason = scope_result.is_target_authorized(ip)
    if not allowed:
        return None, reason

    limits = scope_result.scope.limits
    port_list = (ports or scope_result.scope.ports or list(DEFAULT_SAFE_PORTS))[: limits.max_active_ports]
    # Never actively probe OT/life-safety ports!
    safe_ports = [p for p in port_list if p not in OT_SAFETY_PORTS]
    min_interval = 1.0 / max(0.1, limits.rate_limit_rps)
    open_services: list[ServiceRecord] = []

    for port in safe_ports:
        t0 = time.monotonic()
        try:
            with socket.create_connection((ip, port), timeout=limits.connect_timeout_seconds):
                is_tls = port in {443, 636, 8443, 8006, 10443}
                banner, headers, auth_req = ("", {}, None)
                tls_info: dict[str, object] = {}
                if profile in {ExecutionProfile.SAFE, ExecutionProfile.AUTHENTICATED, ExecutionProfile.CONTROLLED_VALIDATION}:
                    if is_tls:
                        tls_info = _inspect_tls_cert(ip, port, limits.connect_timeout_seconds)
                    else:
                        banner, headers, auth_req = _grab_safe_banner(ip, port, limits.connect_timeout_seconds)
                open_services.append(
                    ServiceRecord(
                        port=port,
                        protocol="tcp",
                        service_name=PORT_SERVICE_MAP.get(port, "unknown"),
                        banner=banner,
                        tls_enabled=bool(tls_info.get("tls_enabled", is_tls)),
                        tls_version=str(tls_info.get("tls_version", "")),
                        tls_cipher=str(tls_info.get("tls_cipher", "")),
                        cert_subject=str(tls_info.get("cert_subject", "")),
                        cert_issuer=str(tls_info.get("cert_issuer", "")),
                        cert_not_after=str(tls_info.get("cert_not_after", "")),
                        cert_self_signed=tls_info.get("cert_self_signed"),  # type: ignore[arg-type]
                        cert_key_bits=tls_info.get("cert_key_bits"),  # type: ignore[arg-type]
                        auth_required=auth_req,
                        http_headers=headers,
                        metadata={"cert_expired": tls_info.get("cert_expired", False)} if tls_info else {},
                    )
                )
        except OSError:
            pass
        elapsed = time.monotonic() - t0
        if elapsed < min_interval:
            time.sleep(min_interval - elapsed)

    if not open_services:
        return None, "No open safe TCP services detected."
    hostname = resolve_ptr(ip)
    vlan, zone = scope_result.resolve_vlan_zone(ip)
    return (
        AssetRecord(
            asset_id=make_asset_id(engagement_id, ip),
            engagement_id=engagement_id,
            ip=ip,
            hostname=hostname,
            vlan=vlan,
            zone=zone,
            registered_in_baseline=False,
            services=open_services,
            classification_signals=["active_safe_discovery"],
        ),
        f"Discovered {len(open_services)} open service(s).",
    )
