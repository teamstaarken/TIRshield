"""Abstract database connector interface and shared TLS/network safety utilities."""

from __future__ import annotations

import socket
import ssl
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from ..core.models import SafetyOptions, TargetAsset
from ..core.safety import SafetyGuard

WEAK_CIPHER_TOKENS = ("RC4", "3DES", "DES", "NULL", "EXPORT", "EXP", "ADH", "AECDH", "MD5")
WEAK_TLS_VERSIONS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}


@dataclass
class TLSInspectionResult:
    supported: bool = False
    required: bool = False
    protocol_version: str = ""
    cipher_name: str = ""
    cipher_bits: int = 0
    is_weak_protocol: bool = False
    is_weak_cipher: bool = False
    accepted_weak_protocols: list[str] = field(default_factory=list)
    accepted_weak_ciphers: list[str] = field(default_factory=list)
    cert_subject: dict[str, str] = field(default_factory=dict)
    cert_issuer: dict[str, str] = field(default_factory=dict)
    cert_not_after: str = ""
    cert_expired: bool = False
    cert_self_signed: bool = False
    hostname_matches: bool = True
    error: str = ""


@dataclass
class AuthProbeResult:
    authentication_required: bool = True
    mechanisms: list[str] = field(default_factory=list)
    weak_mechanisms: list[str] = field(default_factory=list)
    anonymous_allowed: bool = False
    authenticated: bool = False
    authenticated_user: str = ""
    error: str = ""


@dataclass
class QueryResult:
    columns: list[str] = field(default_factory=list)
    rows: list[tuple[Any, ...]] = field(default_factory=list)
    row_count: int = 0
    error: str = ""
    raw: Any = None


@dataclass
class ProtocolValidationProfile:
    """Deep per-engine wire protocol validation profile (Recommendation A)."""

    engine: str
    protocol_version: str = ""
    build_edition: str = ""
    handshake_rtt_ms: float = 0.0
    server_capabilities: list[str] = field(default_factory=list)
    advertised_auth_mechanisms: list[str] = field(default_factory=list)
    auth_failure_analysis: dict[str, Any] = field(default_factory=dict)
    protocol_error_analysis: dict[str, Any] = field(default_factory=dict)
    insecure_protocol_flags: list[str] = field(default_factory=list)
    connection_behavior: str = ""
    response_fingerprint: str = ""


class ProtocolValidationEngine(ABC):
    """Per-database protocol validation engine interface (never one generic scanner)."""

    @abstractmethod
    def inspect_protocol(self) -> ProtocolValidationProfile:
        """Perform deep protocol-native handshake, capability, error, and fingerprint validation."""


@dataclass
class DatabaseSnapshot:
    engine: str
    version: str = "Unknown"
    patch_level: str = ""
    build_edition: str = ""
    banner: str = ""
    host: str = ""
    port: int = 0
    database_name: str = ""
    instance_name: str = ""
    auth_info: AuthProbeResult = field(default_factory=AuthProbeResult)
    tls_info: TLSInspectionResult = field(default_factory=TLSInspectionResult)
    protocol_profile: ProtocolValidationProfile | None = None
    users: list[dict[str, Any]] = field(default_factory=list)
    privileges: list[dict[str, Any]] = field(default_factory=list)
    roles: list[dict[str, Any]] = field(default_factory=list)
    procedures_and_extensions: list[dict[str, Any]] = field(default_factory=list)
    configuration: dict[str, Any] = field(default_factory=dict)
    audit_settings: dict[str, Any] = field(default_factory=dict)
    encryption_settings: dict[str, Any] = field(default_factory=dict)
    backup_settings: dict[str, Any] = field(default_factory=dict)
    linked_systems: list[dict[str, Any]] = field(default_factory=list)
    sensitive_columns: list[dict[str, Any]] = field(default_factory=list)
    parsed_config_files: dict[str, dict[str, Any]] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


def inspect_tls_socket(
    sock: socket.socket,
    server_hostname: str,
    timeout: float = 4.0,
) -> TLSInspectionResult:
    """Wrap an already-negotiated TCP socket in TLS and inspect protocol, cipher, and certificate health."""
    result = TLSInspectionResult()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        sock.settimeout(timeout)
        with ctx.wrap_socket(sock, server_hostname=server_hostname) as tls_sock:
            result.supported = True
            result.protocol_version = str(tls_sock.version() or "")
            cipher = tls_sock.cipher()
            if cipher:
                result.cipher_name = str(cipher[0])
                result.cipher_bits = int(cipher[2] or 0)
            result.is_weak_protocol = result.protocol_version in WEAK_TLS_VERSIONS
            upper_cipher = result.cipher_name.upper()
            result.is_weak_cipher = any(tok in upper_cipher for tok in WEAK_CIPHER_TOKENS) or (
                0 < result.cipher_bits < 128
            )
            cert = tls_sock.getpeercert() or {}
            # getpeercert() with CERT_NONE returns empty dict in stdlib unless binary_form=True; parse safely
            if not cert:
                der = tls_sock.getpeercert(binary_form=True)
                if der:
                    _populate_x509_from_der(der, server_hostname, result)
            else:
                result.cert_subject = dict(x[0] for x in cert.get("subject", ()))
                result.cert_issuer = dict(x[0] for x in cert.get("issuer", ()))
                result.cert_not_after = str(cert.get("notAfter", ""))
                result.cert_self_signed = result.cert_subject == result.cert_issuer and bool(result.cert_subject)
    except Exception as exc:
        result.error = str(exc)
    return result


def enumerate_weak_tls_support(
    open_tls_ready_socket: Any,
    server_hostname: str,
    result: TLSInspectionResult,
    timeout: float = 2.0,
) -> TLSInspectionResult:
    """Probe whether a TLS-capable DB endpoint also accepts deprecated protocols or weak ciphers."""
    if not result.supported:
        return result

    weak_proto_candidates: list[tuple[str, Any]] = []
    for label, attr in (("TLSv1.0", "TLSv1"), ("TLSv1.1", "TLSv1_1")):
        tls_ver = getattr(ssl.TLSVersion, attr, None)
        if tls_ver is not None:
            weak_proto_candidates.append((label, tls_ver))

    for label, ver_enum in weak_proto_candidates:
        sock = None
        try:
            import warnings

            sock = open_tls_ready_socket()
            if sock is None:
                continue
            sock.settimeout(timeout)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                ctx.minimum_version = ver_enum
                ctx.maximum_version = ver_enum
            with ctx.wrap_socket(sock, server_hostname=server_hostname) as tls_sock:
                if tls_sock.version():
                    result.accepted_weak_protocols.append(label)
                    result.is_weak_protocol = True
        except Exception:
            pass
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    for cipher_str in ("RC4-SHA:RC4-MD5", "DES-CBC3-SHA", "aNULL:eNULL"):
        sock = None
        try:
            sock = open_tls_ready_socket()
            if sock is None:
                continue
            sock.settimeout(timeout)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.set_ciphers(cipher_str)
            with ctx.wrap_socket(sock, server_hostname=server_hostname) as tls_sock:
                c = tls_sock.cipher()
                if c:
                    result.accepted_weak_ciphers.append(str(c[0]))
                    result.is_weak_cipher = True
        except Exception:
            pass
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
    return result


def _populate_x509_from_der(der_bytes: bytes, hostname: str, result: TLSInspectionResult) -> None:
    try:
        from cryptography import x509

        cert = x509.load_der_x509_certificate(der_bytes)
        result.cert_subject = {attr.oid._name: str(attr.value) for attr in cert.subject}
        result.cert_issuer = {attr.oid._name: str(attr.value) for attr in cert.issuer}
        not_after = getattr(cert, "not_valid_after_utc", None)
        if not_after is None:
            not_after = cert.not_valid_after.replace(tzinfo=UTC)
        result.cert_not_after = not_after.isoformat()
        result.cert_expired = not_after < datetime.now(UTC)
        result.cert_self_signed = cert.subject == cert.issuer
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            names = [str(n).lower() for n in san.value.get_values_for_type(x509.DNSName)]
            ips = [str(ip) for ip in san.value.get_values_for_type(x509.IPAddress)]
            cn = result.cert_subject.get("commonName", "").lower()
            host_low = hostname.lower()
            result.hostname_matches = (
                host_low in names
                or host_low in ips
                or host_low == cn
                or any(n.startswith("*.") and host_low.endswith(n[1:]) for n in names)
            )
        except x509.ExtensionNotFound:
            cn = result.cert_subject.get("commonName", "").lower()
            result.hostname_matches = bool(cn and cn == hostname.lower())
    except Exception:
        pass


class DatabaseConnector(ABC):
    """Standard database connector interface (SOW Section 8.4)."""

    engine_name: str = "unknown"
    default_port: int = 0

    def __init__(
        self,
        target: TargetAsset,
        credentials: dict[str, Any] | None = None,
        safety_guard: SafetyGuard | None = None,
        safety_options: SafetyOptions | None = None,
    ) -> None:
        self.target = target
        self.credentials = dict(credentials or {})
        self.safety_guard = safety_guard
        self.safety_options = safety_options or (
            safety_guard.options if safety_guard is not None else SafetyOptions()
        )
        self._connected = False

    def __enter__(self) -> "DatabaseConnector":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _guard_request(self) -> None:
        if self.safety_guard is not None:
            self.safety_guard.check_active()
            self.safety_guard.rate_limiter.acquire()

    @abstractmethod
    def validate_connection(self) -> tuple[bool, str]:
        """Validate reachability / target existence and return (ok, message)."""

    @abstractmethod
    def identify_engine_and_version(self) -> tuple[str, str, str]:
        """Return (engine_name, version, banner)."""

    @abstractmethod
    def identify_authentication_methods(self) -> AuthProbeResult:
        """Identify server authentication methods and whether auth is enforced."""

    @abstractmethod
    def inspect_tls(self) -> TLSInspectionResult:
        """Inspect transport-layer security (TLS support, cipher strength, certificate)."""

    @abstractmethod
    def attempt_login(self, username: str, password: str) -> tuple[bool, str]:
        """Attempt controlled credential verification with lockout safety."""

    @abstractmethod
    def enumerate_permissions(self) -> dict[str, Any]:
        """Enumerate users, roles, and privileges where authorized."""

    @abstractmethod
    def collect_configuration(self) -> DatabaseSnapshot:
        """Collect deep security posture snapshot (live DB + approved config files)."""

    @abstractmethod
    def execute_safe_query(self, query: str, params: tuple[Any, ...] | None = None) -> QueryResult:
        """Execute a read-only / policy-validated query with timeout and row caps."""

    @abstractmethod
    def close(self) -> None:
        """Close all underlying sockets or driver handles safely."""
