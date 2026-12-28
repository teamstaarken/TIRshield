"""Safe, read-only protocol security adapters covering all 18 SOW protocols + BMC/AD/Storage (M8)."""

from __future__ import annotations

from datetime import UTC, datetime

from tirinfra.core.enums import (
    ConfidenceTier,
    DeviceCategory,
    Severity,
    ValidationStatus,
)
from tirinfra.core.models import (
    AssetRecord,
    ComplianceMapping,
    EvidenceItem,
    FindingRecord,
    ServiceRecord,
)
from tirinfra.core.security import sha256_text
from tirinfra.protocols.registry import GLOBAL_PROTOCOL_REGISTRY, ProtocolAdapter

_WEAK_TLS_VERSIONS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}
_WEAK_CIPHER_TOKENS = ("RC4", "DES", "3DES", "EXPORT", "NULL", "MD5", "ADH", "AECDH")


def _build_finding(
    asset: AssetRecord,
    svc: ServiceRecord,
    *,
    rule_id: str,
    title: str,
    severity: Severity,
    description: str,
    business_impact: str,
    remediation: str,
    evidence_summary: str,
    evidence_content: str,
    reproduction: str = "",
    compliance: ComplianceMapping | None = None,
    confidence: ConfidenceTier = ConfidenceTier.CONFIGURATION_WEAKNESS,
    validation: ValidationStatus = ValidationStatus.OBSERVED,
    category: str = "protocol",
) -> FindingRecord:
    fid = f"FND-{sha256_text(f'{asset.engagement_id}|{asset.asset_id}|{rule_id}|{svc.port}')[:8].upper()}"
    ev_id = f"EVD-{sha256_text(f'{fid}|{evidence_content}')[:8].upper()}"
    return FindingRecord(
        finding_id=fid,
        engagement_id=asset.engagement_id,
        asset_id=asset.asset_id,
        ip=asset.ip,
        port=svc.port,
        protocol=svc.protocol,
        vendor=asset.vendor,
        model=asset.model,
        device_category=asset.device_category,
        rule_id=rule_id,
        title=title,
        category=category,
        severity=severity,
        confidence_tier=confidence,
        validation_status=validation,
        business_impact=business_impact,
        description=description,
        reproduction=reproduction or f"Inspect service metadata on {asset.ip}:{svc.port}/{svc.protocol}.",
        remediation=remediation,
        compliance=compliance or ComplianceMapping(),
        evidence=[
            EvidenceItem(
                evidence_id=ev_id,
                finding_id=fid,
                evidence_type="metadata",
                summary=evidence_summary,
                content=evidence_content,
                sha256=sha256_text(evidence_content),
                redacted=True,
            )
        ],
    )


def _eval_telnet(asset: AssetRecord, svc: ServiceRecord) -> list[FindingRecord]:
    sev = (
        Severity.CRITICAL
        if asset.device_category in {DeviceCategory.FIREWALL, DeviceCategory.ROUTER, DeviceCategory.SWITCH, DeviceCategory.BIOMETRIC, DeviceCategory.ACCESS_CONTROL}
        else Severity.HIGH
    )
    return [
        _build_finding(
            asset,
            svc,
            rule_id="PROTO-TELNET-001",
            title="Cleartext Telnet Management Interface Exposed",
            severity=sev,
            description="Telnet transmits administrative credentials and commands in plaintext.",
            business_impact="Network observers can capture admin credentials and take over the device.",
            remediation="Disable Telnet and enforce SSHv2 restricted to the management VLAN.",
            evidence_summary="Open Telnet service detected",
            evidence_content=f"port={svc.port}/{svc.protocol} service={svc.service_name} banner={svc.banner}",
            compliance=ComplianceMapping(
                cis=["CIS-4.5"],
                nist_csf=["PR.DS-02"],
                nist_800_53=["SC-8", "IA-5"],
                iso_27001=["A.8.24"],
                pci_dss=["2.2.7", "4.2.1"],
                mitre_attack=["T1021.004", "T1040"],
                cwe=["CWE-319"],
                cert_in=["CERT-In-Secure-Mgmt"],
            ),
        )
    ]


def _eval_ftp_tftp(asset: AssetRecord, svc: ServiceRecord) -> list[FindingRecord]:
    is_tftp = svc.port == 69 or svc.service_name.lower() == "tftp"
    return [
        _build_finding(
            asset,
            svc,
            rule_id="PROTO-TFTP-001" if is_tftp else "PROTO-FTP-001",
            title="Unauthenticated TFTP Service Exposed" if is_tftp else "Insecure Cleartext FTP Service Exposed",
            severity=Severity.HIGH if is_tftp else Severity.MEDIUM,
            description=(
                "TFTP provides zero authentication or encryption and frequently exposes firmware or device configs."
                if is_tftp
                else "FTP transmits credentials and transferred files (configs/firmware/scans) in plaintext."
            ),
            business_impact="Exposure of configuration backups, firmware images, or credentials.",
            remediation="Disable FTP/TFTP and migrate to SFTP/SCP/FTPS restricted to management networks.",
            evidence_summary="Insecure file transfer service",
            evidence_content=f"port={svc.port}/{svc.protocol} service={svc.service_name} banner={svc.banner}",
            compliance=ComplianceMapping(
                cis=["CIS-4.5"],
                nist_800_53=["SC-8"],
                iso_27001=["A.8.24"],
                pci_dss=["4.2.1"],
                cwe=["CWE-319"],
            ),
        )
    ]


def _eval_http(asset: AssetRecord, svc: ServiceRecord) -> list[FindingRecord]:
    findings: list[FindingRecord] = []
    if not svc.tls_enabled:
        sev = (
            Severity.HIGH
            if asset.device_category in {DeviceCategory.FIREWALL, DeviceCategory.ROUTER, DeviceCategory.SWITCH, DeviceCategory.BIOMETRIC, DeviceCategory.ACCESS_CONTROL, DeviceCategory.NVR_DVR, DeviceCategory.BMC_OOB, DeviceCategory.HYPERVISOR}
            else Severity.MEDIUM
        )
        findings.append(
            _build_finding(
                asset,
                svc,
                rule_id="PROTO-HTTP-001",
                title="Unencrypted HTTP Administrative/Web Interface Exposed",
                severity=sev,
                description="Device exposes an HTTP interface without transport encryption (TLS).",
                business_impact="Session cookies, admin credentials, or device settings can be intercepted or altered in transit.",
                remediation="Disable plaintext HTTP management and enforce HTTPS (TLS 1.2+) restricted to approved VLANs.",
                evidence_summary="Cleartext HTTP service observed",
                evidence_content=f"port={svc.port} headers={svc.http_headers} banner={svc.banner}",
                compliance=ComplianceMapping(
                    cis=["CIS-4.5"],
                    nist_800_53=["SC-8"],
                    iso_27001=["A.8.24"],
                    pci_dss=["4.2.1"],
                    cwe=["CWE-319"],
                ),
            )
        )
    # Security headers inspection when headers are available
    hdrs = {k.lower(): v for k, v in svc.http_headers.items()}
    if hdrs:
        missing = [
            h
            for h in ("x-frame-options", "x-content-type-options")
            if h not in hdrs
        ]
        if svc.tls_enabled and "strict-transport-security" not in hdrs:
            missing.append("strict-transport-security")
        if missing:
            findings.append(
                _build_finding(
                    asset,
                    svc,
                    rule_id="PROTO-HTTP-002",
                    title="Missing Defensive HTTP Security Headers on Web Interface",
                    severity=Severity.LOW,
                    description=f"Web management interface omits recommended security headers: {', '.join(missing)}.",
                    business_impact="Increases exposure to clickjacking, MIME-sniffing, or SSL-strip attacks against admins.",
                    remediation="Enable HSTS, X-Frame-Options (DENY/SAMEORIGIN), and X-Content-Type-Options: nosniff where firmware supports it.",
                    evidence_summary="HTTP response headers analyzed",
                    evidence_content=f"missing={missing} observed_keys={sorted(hdrs.keys())}",
                    compliance=ComplianceMapping(cwe=["CWE-693"]),
                )
            )
        if hdrs.get("www-authenticate", "").lower().startswith("basic") and not svc.tls_enabled:
            findings.append(
                _build_finding(
                    asset,
                    svc,
                    rule_id="AUTH-HTTP-BASIC-001",
                    title="HTTP Basic Authentication Over Cleartext Transport",
                    severity=Severity.HIGH,
                    description="Web interface advertises HTTP Basic authentication over unencrypted HTTP.",
                    business_impact="Base64-encoded administrative credentials are exposed in plaintext on the wire.",
                    remediation="Require HTTPS before authentication and prefer modern session/MFA-backed admin portals.",
                    evidence_summary="WWW-Authenticate Basic without TLS",
                    evidence_content=f"www-authenticate={hdrs.get('www-authenticate')} port={svc.port}",
                    category="authentication",
                    compliance=ComplianceMapping(
                        nist_800_53=["IA-5", "SC-8"],
                        pci_dss=["4.2.1"],
                        cwe=["CWE-319", "CWE-522"],
                    ),
                )
            )
    return findings


def _eval_tls(asset: AssetRecord, svc: ServiceRecord) -> list[FindingRecord]:
    if not svc.tls_enabled:
        return []
    findings: list[FindingRecord] = []
    if svc.tls_version in _WEAK_TLS_VERSIONS:
        findings.append(
            _build_finding(
                asset,
                svc,
                rule_id="PROTO-TLS-001",
                title=f"Deprecated TLS Protocol Version Negotiated ({svc.tls_version})",
                severity=Severity.HIGH,
                description=f"Service negotiated deprecated protocol {svc.tls_version}, vulnerable to downgrade and cryptographic attacks.",
                business_impact="Compromises confidentiality and integrity of administrative/data sessions.",
                remediation="Disable SSLv2/SSLv3/TLS 1.0/TLS 1.1 and require TLS 1.2 or TLS 1.3 only.",
                evidence_summary="TLS handshake metadata",
                evidence_content=f"port={svc.port} tls_version={svc.tls_version} cipher={svc.tls_cipher}",
                compliance=ComplianceMapping(
                    nist_800_53=["SC-8", "SC-13"],
                    iso_27001=["A.8.24"],
                    pci_dss=["4.2.1"],
                    cwe=["CWE-327"],
                    cert_in=["CERT-In-TLS"],
                ),
            )
        )
    if svc.tls_cipher and any(tok in svc.tls_cipher.upper() for tok in _WEAK_CIPHER_TOKENS):
        findings.append(
            _build_finding(
                asset,
                svc,
                rule_id="PROTO-TLS-002",
                title=f"Weak TLS Cipher Suite Negotiated ({svc.tls_cipher})",
                severity=Severity.MEDIUM,
                description=f"TLS endpoint supports weak cipher suite {svc.tls_cipher}.",
                business_impact="Weakens encrypted management or data channel security.",
                remediation="Restrict cipher suites to AEAD ciphers (AES-GCM, CHACHA20-POLY1305) with ECDHE forward secrecy.",
                evidence_summary="Weak cipher suite observed",
                evidence_content=f"port={svc.port} cipher={svc.tls_cipher}",
                compliance=ComplianceMapping(nist_800_53=["SC-13"], pci_dss=["4.2.1"], cwe=["CWE-327"]),
            )
        )
    if svc.cert_self_signed:
        findings.append(
            _build_finding(
                asset,
                svc,
                rule_id="PROTO-TLS-003",
                title="Self-Signed TLS Certificate on Infrastructure Interface",
                severity=Severity.LOW,
                description="Endpoint uses a self-signed certificate rather than an enterprise CA-issued certificate.",
                business_impact="Admins grow accustomed to bypassing TLS warnings, enabling man-in-the-middle interception.",
                remediation="Issue certificates from the internal enterprise PKI/CA with proper SAN entries.",
                evidence_summary="Certificate subject equals issuer",
                evidence_content=f"subject={svc.cert_subject} issuer={svc.cert_issuer}",
                compliance=ComplianceMapping(nist_800_53=["SC-17"], iso_27001=["A.8.24"], cwe=["CWE-295"]),
            )
        )
    if svc.cert_not_after:
        try:
            exp = datetime.fromisoformat(svc.cert_not_after.replace("Z", "+00:00"))
            if exp < datetime.now(UTC):
                findings.append(
                    _build_finding(
                        asset,
                        svc,
                        rule_id="PROTO-TLS-004",
                        title="Expired TLS Certificate Detected",
                        severity=Severity.MEDIUM,
                        description=f"TLS certificate expired on {svc.cert_not_after}.",
                        business_impact="Degrades trust validation and may disrupt integrations or encourage warning bypasses.",
                        remediation="Renew and automate TLS certificate rotation for the device.",
                        evidence_summary="Certificate validity expired",
                        evidence_content=f"not_after={svc.cert_not_after} subject={svc.cert_subject}",
                        compliance=ComplianceMapping(nist_800_53=["SC-17"], cwe=["CWE-298"]),
                    )
                )
        except ValueError:
            pass
    if svc.cert_key_bits and svc.cert_key_bits < 2048:
        findings.append(
            _build_finding(
                asset,
                svc,
                rule_id="PROTO-TLS-005",
                title=f"Weak TLS Certificate Public Key ({svc.cert_key_bits}-bit)",
                severity=Severity.MEDIUM,
                description="Certificate key length is below current minimum guidance (2048-bit RSA / 256-bit EC).",
                business_impact="Increases risk of key factorization or signature forgery.",
                remediation="Re-issue certificate with at least 2048-bit RSA or P-256 EC key.",
                evidence_summary="Certificate key length below 2048 bits",
                evidence_content=f"cert_key_bits={svc.cert_key_bits}",
                compliance=ComplianceMapping(nist_800_53=["SC-12", "SC-13"], cwe=["CWE-326"]),
            )
        )
    dh_bits = svc.tls_dh_bits
    dh_note = str(svc.metadata.get("ssl_dh_params", ""))
    if (dh_bits is not None and dh_bits < 2048) or ("weak dh group" in dh_note.lower()):
        bits_label = f"{dh_bits}-bit" if dh_bits is not None else "weak"
        findings.append(
            _build_finding(
                asset,
                svc,
                rule_id="PROTO-TLS-006",
                title=f"Weak Diffie-Hellman Key Exchange ({bits_label} group)",
                severity=Severity.MEDIUM,
                description=(
                    f"TLS service advertises a weak Diffie-Hellman group ({bits_label}). "
                    "Moduli below 2048 bits weaken forward secrecy and expose sessions to Logjam-class attacks."
                ),
                business_impact="Reduces TLS confidentiality against well-resourced network adversaries.",
                remediation="Disable weak 1024-bit / Group 1 DH parameters; prefer ECDHE cipher suites or >=2048-bit DH groups.",
                evidence_summary="Weak DH parameters reported (ssl-dh-params / TLS DHE)",
                evidence_content=f"port={svc.port} tls_dh_bits={dh_bits} cipher={svc.tls_cipher} detail={dh_note[:300]}",
                compliance=ComplianceMapping(
                    nist_800_53=["SC-8", "SC-13"],
                    iso_27001=["A.8.24"],
                    pci_dss=["4.2.1"],
                    cwe=["CWE-326"],
                ),
            )
        )
    if svc.cert_self_signed and ("common" in svc.cert_subject.lower() or "test" in svc.cert_subject.lower()):
        findings.append(
            _build_finding(
                asset,
                svc,
                rule_id="PROTO-TLS-007",
                title="Placeholder / Long-Lived Self-Signed TLS Certificate",
                severity=Severity.HIGH,
                description="TLS certificate appears to use a placeholder/test subject (e.g. 'common'/'test') with self-signed trust.",
                business_impact="Prevents reliable server authentication and facilitates MITM interception.",
                remediation="Replace with a CA-issued certificate matching the host FQDN with <= 398-day validity.",
                evidence_summary="Placeholder self-signed certificate",
                evidence_content=f"subject={svc.cert_subject} not_after={svc.cert_not_after}",
                compliance=ComplianceMapping(iso_27001=["A.8.24"], nist_800_53=["SC-17"], cwe=["CWE-295"]),
            )
        )
    return findings


def _eval_snmp(asset: AssetRecord, svc: ServiceRecord) -> list[FindingRecord]:
    findings: list[FindingRecord] = []
    meta_ver = str(svc.metadata.get("snmp_version", "")).lower()
    if meta_ver in {"1", "2", "2c", "v1", "v2c"} or svc.metadata.get("snmp_v1_v2c_enabled"):
        findings.append(
            _build_finding(
                asset,
                svc,
                rule_id="PROTO-SNMP-001",
                title="Legacy SNMPv1/v2c Protocol Enabled",
                severity=Severity.HIGH,
                description="SNMPv1/v2c uses plaintext community strings without strong authentication or encryption.",
                business_impact="Exposes full device inventory, routing/VLAN tables, and potentially write access if RW communities exist.",
                remediation="Migrate to SNMPv3 (authPriv with SHA-256 + AES-128+) and restrict polling to the NMS IP via ACL.",
                evidence_summary="SNMP legacy version indicator",
                evidence_content=f"port={svc.port}/{svc.protocol} snmp_version={meta_ver or 'v1/v2c'}",
                compliance=ComplianceMapping(
                    cis=["CIS-4.5"],
                    nist_800_53=["SC-8", "IA-5"],
                    iso_27001=["A.8.24"],
                    pci_dss=["2.2.7"],
                    cwe=["CWE-319", "CWE-522"],
                ),
            )
        )
    elif svc.port == 161:
        findings.append(
            _build_finding(
                asset,
                svc,
                rule_id="PROTO-SNMP-002",
                title="SNMP Service Exposed — Verify SNMPv3 & NMS ACL",
                severity=Severity.MEDIUM,
                description="SNMP port 161 is exposed. Verify SNMPv1/v2c are disabled and SNMPv3 authPriv is restricted to monitoring servers.",
                business_impact="Unrestricted SNMP exposure allows network topology discovery and reconnaissance.",
                remediation="Confirm SNMPv3 authPriv only and permit UDP/161 solely from the authorized NMS subnet.",
                evidence_summary="SNMP endpoint discovered",
                evidence_content=f"port={svc.port}/{svc.protocol} banner={svc.banner}",
                confidence=ConfidenceTier.POTENTIAL,
                compliance=ComplianceMapping(cis=["CIS-12.2"], nist_800_53=["CM-7"]),
            )
        )
    return findings


def _eval_ssh(asset: AssetRecord, svc: ServiceRecord) -> list[FindingRecord]:
    findings: list[FindingRecord] = []
    if "ssh-1." in svc.banner.lower():
        findings.append(
            _build_finding(
                asset,
                svc,
                rule_id="PROTO-SSH-001",
                title="Deprecated SSHv1 Protocol Supported",
                severity=Severity.HIGH,
                description="SSH banner advertises legacy SSH-1.x support, which contains fundamental cryptographic flaws.",
                business_impact="Allows session interception or credential compromise on management plane.",
                remediation="Disable SSHv1 and enforce SSHv2 with modern KEX/MAC/cipher suites.",
                evidence_summary="SSHv1 banner detected",
                evidence_content=f"banner={svc.banner}",
                compliance=ComplianceMapping(nist_800_53=["SC-13"], pci_dss=["2.2.7"], cwe=["CWE-327"]),
            )
        )
    elif asset.zone.value in {"guest", "user_corp", "iot"}:
        findings.append(
            _build_finding(
                asset,
                svc,
                rule_id="PROTO-SSH-002",
                title="SSH Management Interface Exposed Outside Management Zone",
                severity=Severity.MEDIUM,
                description=f"SSH service on {asset.device_category.value} is placed in zone '{asset.zone.value}'.",
                business_impact="Broadens administrative attack surface to untrusted or corporate user networks.",
                remediation="Restrict SSH access strictly to dedicated jump hosts / management VLAN via ACL.",
                evidence_summary="SSH zone placement review",
                evidence_content=f"port={svc.port} zone={asset.zone.value} banner={svc.banner}",
                compliance=ComplianceMapping(cis=["CIS-4.7", "CIS-12.2"], nist_800_53=["AC-17", "CM-7"]),
            )
        )
    return findings


def _eval_printing(asset: AssetRecord, svc: ServiceRecord) -> list[FindingRecord]:
    if svc.port == 9100 or svc.service_name.lower() == "jetdirect":
        return [
            _build_finding(
                asset,
                svc,
                rule_id="PROTO-PRINT-9100",
                title="Unauthenticated Raw JetDirect Printing Port (9100) Exposed",
                severity=Severity.MEDIUM,
                description="JetDirect (TCP/9100) accepts raw print jobs without authentication or encryption.",
                business_impact="Permits unauthorized print jobs, queue disruption, or access to PJL configuration commands.",
                remediation="Disable port 9100 if unused, or restrict access strictly to the central print server VLAN.",
                evidence_summary="Raw JetDirect port exposed",
                evidence_content=f"port={svc.port}/{svc.protocol} device={asset.vendor} {asset.model}",
                compliance=ComplianceMapping(cis=["CIS-4.8"], nist_800_53=["CM-7"], cwe=["CWE-306"]),
            )
        ]
    if svc.port == 515 or svc.service_name.lower() == "lpd":
        return [
            _build_finding(
                asset,
                svc,
                rule_id="PROTO-PRINT-LPD",
                title="Legacy LPD Printing Service (515) Exposed",
                severity=Severity.LOW,
                description="Legacy Line Printer Daemon lacks modern authentication and encryption.",
                business_impact="Unnecessary legacy attack surface and print queue abuse risk.",
                remediation="Disable LPD and standardize on IPPS (IPP over TLS) via authenticated print server.",
                evidence_summary="Legacy LPD service exposed",
                evidence_content=f"port={svc.port}/{svc.protocol}",
                compliance=ComplianceMapping(cis=["CIS-4.8"], nist_800_53=["CM-7"]),
            )
        ]
    if (svc.port == 631 or svc.service_name.lower() == "ipp") and not svc.tls_enabled:
        return [
            _build_finding(
                asset,
                svc,
                rule_id="PROTO-PRINT-IPP",
                title="Unencrypted IPP Printing Service Exposed",
                severity=Severity.MEDIUM,
                description="IPP is exposed without TLS (IPPS). Document metadata and payloads traverse unencrypted.",
                business_impact="Potential eavesdropping of sensitive printed documents on shared segments.",
                remediation="Enforce IPPS (TLS 1.2+) with print-server authentication; disable direct client printing.",
                evidence_summary="Plaintext IPP service",
                evidence_content=f"port={svc.port}/{svc.protocol} tls_enabled={svc.tls_enabled}",
                compliance=ComplianceMapping(nist_800_53=["SC-8"], cwe=["CWE-319"]),
            )
        ]
    return []


def _eval_surveillance(asset: AssetRecord, svc: ServiceRecord) -> list[FindingRecord]:
    if svc.port == 554 or svc.service_name.lower() == "rtsp":
        unauth = svc.auth_required is False
        return [
            _build_finding(
                asset,
                svc,
                rule_id="PROTO-RTSP-001",
                title="Unencrypted RTSP Video Stream Service Exposed" + (" (Unauthenticated)" if unauth else ""),
                severity=Severity.HIGH if unauth else Severity.MEDIUM,
                description="RTSP typically carries surveillance video and Basic/Digest auth without TLS encryption. (No live video was extracted.)",
                business_impact="Surveillance privacy exposure and potential unauthorized monitoring if reachable from non-CCTV VLANs.",
                remediation="Isolate cameras/NVRs on a dedicated CCTV VLAN, enforce strong per-device credentials, and enable RTSPS where supported.",
                evidence_summary="RTSP metadata indicator (no video extracted)",
                evidence_content=f"port={svc.port} auth_required={svc.auth_required} tls={svc.tls_enabled}",
                compliance=ComplianceMapping(nist_800_53=["SC-8", "SC-7"], cwe=["CWE-319"]),
            )
        ]
    if svc.port == 1935 or svc.service_name.lower() == "rtmp":
        return [
            _build_finding(
                asset,
                svc,
                rule_id="PROTO-RTMP-001",
                title="Unencrypted RTMP Streaming Service Exposed",
                severity=Severity.MEDIUM,
                description="RTMP carries media streams in plaintext without modern transport security.",
                business_impact="Unauthorized stream interception or injection risk.",
                remediation="Disable RTMP if unused or migrate to RTMPS/SRT restricted to the NVR VLAN.",
                evidence_summary="RTMP port detected",
                evidence_content=f"port={svc.port}/{svc.protocol}",
                compliance=ComplianceMapping(nist_800_53=["SC-8"], cwe=["CWE-319"]),
            )
        ]
    if svc.port in {3702, 8000, 37777}:
        return [
            _build_finding(
                asset,
                svc,
                rule_id="PROTO-CCTV-DISC",
                title=f"Surveillance Discovery/Proprietary Service Exposed ({svc.service_name or svc.port})",
                severity=Severity.MEDIUM,
                description="ONVIF WS-Discovery or proprietary camera/NVR management protocol is reachable. Verify authentication and VLAN isolation.",
                business_impact="Facilitates automated surveillance enumeration and exposes vendor firmware services.",
                remediation="Restrict camera/NVR management ports exclusively to the NVR server and security console VLAN.",
                evidence_summary="Surveillance protocol metadata",
                evidence_content=f"port={svc.port}/{svc.protocol} service={svc.service_name}",
                confidence=ConfidenceTier.POTENTIAL,
                compliance=ComplianceMapping(cis=["CIS-12.2"], nist_800_53=["SC-7", "CM-7"]),
            )
        ]
    return []


def _eval_biometric(asset: AssetRecord, svc: ServiceRecord) -> list[FindingRecord]:
    return [
        _build_finding(
            asset,
            svc,
            rule_id="PROTO-BIO-4370",
            title="Biometric Terminal Vendor Protocol Exposed (ZKTeco/eSSL TCP 4370)",
            severity=Severity.CRITICAL if asset.zone.value in {"guest", "user_corp", "iot"} else Severity.HIGH,
            description=(
                "Proprietary attendance/biometric terminal communication port (4370) is exposed. "
                "Legacy implementations often lack transport encryption and strong communication keys. "
                "(No biometric, attendance, or door commands were sent.)"
            ),
            business_impact="Potential tampering with attendance logs, employee PII exposure, or physical access control impact.",
            remediation="Isolate biometric terminals on a strict Biometric/PACS VLAN allowing only the central attendance server IP; enable device comm-key/TLS where supported.",
            evidence_summary="Biometric TCP/4370 exposure indicator",
            evidence_content=f"port={svc.port}/{svc.protocol} zone={asset.zone.value} vendor={asset.vendor}",
            compliance=ComplianceMapping(
                cis=["CIS-12.2"],
                nist_800_53=["SC-7", "SC-8", "PE-3"],
                iso_27001=["A.7.2", "A.8.22"],
                cwe=["CWE-319", "CWE-306"],
            ),
        )
    ]


def _eval_smb_ldap_smtp(asset: AssetRecord, svc: ServiceRecord) -> list[FindingRecord]:
    if svc.port in {139, 445} or svc.service_name.lower() in {"smb", "netbios-ssn"}:
        smbv1 = bool(svc.metadata.get("smbv1_enabled"))
        signing_off = svc.metadata.get("smb_signing_required") is False
        if smbv1 or signing_off:
            return [
                _build_finding(
                    asset,
                    svc,
                    rule_id="PROTO-SMB-001",
                    title="Insecure SMB Configuration (SMBv1 or Signing Disabled)",
                    severity=Severity.HIGH if smbv1 else Severity.MEDIUM,
                    description="SMBv1 is deprecated and vulnerable to wormable exploits; disabled SMB signing enables relay attacks.",
                    business_impact="Lateral movement, credential relay, or ransomware propagation across segments.",
                    remediation="Disable SMBv1, enforce SMBv3 with mandatory signing and encryption where supported.",
                    evidence_summary="SMB metadata indicators",
                    evidence_content=f"smbv1={smbv1} signing_required={svc.metadata.get('smb_signing_required')}",
                    compliance=ComplianceMapping(cis=["CIS-4.8"], nist_800_53=["SC-8", "CM-7"], mitre_attack=["T1557.001"]),
                )
            ]
        return [
            _build_finding(
                asset,
                svc,
                rule_id="PROTO-SMB-002",
                title="SMB File Sharing Service Exposed — Verify Signing & Guest Access",
                severity=Severity.LOW,
                description="SMB port is open on infrastructure asset; verify guest/anonymous shares and SMB signing policies.",
                business_impact="Unrestricted shares on printers/NAS may expose scanned documents or backups.",
                remediation="Restrict SMB to authorized subnets, disable SMBv1/anonymous shares, and enforce signing.",
                evidence_summary="SMB port open",
                evidence_content=f"port={svc.port} device={asset.device_category.value}",
                confidence=ConfidenceTier.POTENTIAL,
                compliance=ComplianceMapping(nist_800_53=["CM-7"]),
            )
        ]
    if svc.port == 389 and not svc.tls_enabled:
        return [
            _build_finding(
                asset,
                svc,
                rule_id="PROTO-LDAP-001",
                title="Cleartext LDAP Directory Integration Exposed",
                severity=Severity.MEDIUM,
                description="LDAP on TCP/389 without StartTLS/LDAPS transmits directory bind credentials in cleartext.",
                business_impact="Credential exposure of AD service accounts configured on printers, firewalls, or NAS.",
                remediation="Migrate integrations to LDAPS (TCP/636) with certificate validation and least-privilege bind accounts.",
                evidence_summary="Unencrypted LDAP port",
                evidence_content=f"port={svc.port} tls_enabled={svc.tls_enabled}",
                compliance=ComplianceMapping(nist_800_53=["SC-8", "IA-5"], cwe=["CWE-319"]),
            )
        ]
    if svc.port == 25 and not svc.tls_enabled:
        return [
            _build_finding(
                asset,
                svc,
                rule_id="PROTO-SMTP-001",
                title="Unencrypted SMTP Service Indicator (Verify Scan-to-Email TLS/Auth)",
                severity=Severity.LOW,
                description="SMTP service observed without TLS metadata. Verify StartTLS and authenticated relay restrictions.",
                business_impact="Open relay or plaintext SMTP credential exposure on printer/alert integrations.",
                remediation="Enforce SMTP submission over TLS (587/465) with dedicated least-privilege relay credentials.",
                evidence_summary="SMTP service metadata",
                evidence_content=f"port={svc.port} banner={svc.banner}",
                confidence=ConfidenceTier.POTENTIAL,
                compliance=ComplianceMapping(nist_800_53=["SC-8"]),
            )
        ]
    return []


def _eval_dns_ntp(asset: AssetRecord, svc: ServiceRecord) -> list[FindingRecord]:
    if svc.port == 53 and svc.metadata.get("axfr_allowed"):
        return [
            _build_finding(
                asset,
                svc,
                rule_id="PROTO-DNS-001",
                title="Unrestricted DNS Zone Transfer (AXFR) Indicator",
                severity=Severity.MEDIUM,
                description="DNS metadata indicates unrestricted zone transfer configuration.",
                business_impact="Exposes full internal DNS naming, IP layout, and service records.",
                remediation="Restrict AXFR strictly to authorized secondary DNS servers with TSIG keys.",
                evidence_summary="DNS AXFR metadata",
                evidence_content=f"axfr_allowed=True port={svc.port}",
                compliance=ComplianceMapping(nist_800_53=["SC-20"], cwe=["CWE-200"]),
            )
        ]
    if svc.port == 123 and svc.metadata.get("monlist_enabled"):
        return [
            _build_finding(
                asset,
                svc,
                rule_id="PROTO-NTP-001",
                title="NTP Legacy Mode-6/Monlist Exposure Indicator",
                severity=Severity.MEDIUM,
                description="NTP configuration indicates legacy monlist/mode-6 queries permitted.",
                business_impact="Information disclosure of recent NTP clients and amplification risk.",
                remediation="Upgrade NTP daemon and add `noquery`/`nopeer` restrictions; use authenticated NTP where critical.",
                evidence_summary="NTP monlist metadata",
                evidence_content=f"monlist_enabled=True port={svc.port}",
                compliance=ComplianceMapping(nist_800_53=["CM-7", "AU-8"]),
            )
        ]
    return []


def _eval_oob_remote_storage(asset: AssetRecord, svc: ServiceRecord) -> list[FindingRecord]:
    if svc.port == 623 or svc.service_name.lower() == "ipmi":
        return [
            _build_finding(
                asset,
                svc,
                rule_id="PROTO-IPMI-001",
                title="Out-of-Band Management (IPMI/BMC) Exposed",
                severity=Severity.CRITICAL,
                description="IPMI/BMC interface gives bare-metal power, console, and firmware control over host servers.",
                business_impact="Compromise grants total takeover of the underlying hypervisor or physical server.",
                remediation="Isolate all BMC/iDRAC/iLO ports on a dedicated air-gapped OOB VLAN, disable IPMI v1.5/cipher 0, and enforce Redfish HTTPS.",
                evidence_summary="IPMI/BMC exposure",
                evidence_content=f"port={svc.port}/{svc.protocol} zone={asset.zone.value}",
                compliance=ComplianceMapping(cis=["CIS-12.2"], nist_800_53=["SC-7", "AC-17"], mitre_attack=["T1190"]),
            )
        ]
    if svc.port in {5900, 3389}:
        out_remote = [
            _build_finding(
                asset,
                svc,
                rule_id=f"PROTO-REMOTE-{svc.port}",
                title=f"Remote Desktop/Console Service Exposed ({svc.service_name.upper() or svc.port})",
                severity=Severity.HIGH if svc.port == 5900 else Severity.MEDIUM,
                description="VNC or RDP interactive remote management port is reachable on the asset.",
                business_impact="High-value lateral movement and ransomware entry point if unsegmented or weakly authenticated.",
                remediation="Restrict remote access behind VPN/MFA jump hosts; disable unencrypted VNC in favor of tunneled/TLS admin access.",
                evidence_summary="Remote management port",
                evidence_content=f"port={svc.port} zone={asset.zone.value}",
                compliance=ComplianceMapping(cis=["CIS-4.7"], nist_800_53=["AC-17", "IA-2"], mitre_attack=["T1021.001", "T1021.005"]),
            )
        ]
        if svc.metadata.get("rdp_legacy_encryption"):
            out_remote.append(_build_finding(asset, svc, rule_id="PROTO-RDP-002", title="RDP Exposes Legacy Encryption Modes (RC4 / No NLA)", severity=Severity.LOW, description="RDP supports legacy Native RDP/RC4 security layers without enforcing NLA exclusively.", business_impact="Weakens pre-authentication resistance and permits downgrade attacks.", remediation="Enforce NLA/CredSSP exclusively and High encryption level via GPO.", evidence_summary="NSE rdp-enum-encryption", evidence_content=str(svc.metadata.get("rdp_enum_encryption", ""))[:200], compliance=ComplianceMapping(cwe=["CWE-327"])))
        return out_remote
    if svc.port in {2049, 3260}:
        return [
            _build_finding(
                asset,
                svc,
                rule_id=f"PROTO-STOR-{svc.port}",
                title=f"Storage Protocol Exposed ({'NFS' if svc.port == 2049 else 'iSCSI'})",
                severity=Severity.HIGH,
                description="Network storage protocol is reachable; confirm export ACLs, CHAP/Kerberos auth, and dedicated storage VLAN isolation.",
                business_impact="Unauthorized access to backups, VM datastores, or sensitive enterprise repositories.",
                remediation="Isolate NFS/iSCSI on a non-routable storage VLAN with strict host ACLs and authentication.",
                evidence_summary="Storage port exposed",
                evidence_content=f"port={svc.port} zone={asset.zone.value}",
                confidence=ConfidenceTier.POTENTIAL,
                compliance=ComplianceMapping(nist_800_53=["SC-7", "AC-3"]),
            )
        ]
    # Extended infrastructure & DoS NSE posture checks (Supreme VAPT gaps)
    extra: list[FindingRecord] = []
    if svc.metadata.get("http_slowloris_vulnerable"):
        extra.append(_build_finding(asset, svc, rule_id="PROTO-DOS-001", title="Slowloris DoS Vulnerability (CVE-2007-6750)", severity=Severity.HIGH, description="Nmap http-slowloris-check reported target HTTP management interface vulnerable to Slowloris connection exhaustion.", business_impact="Low-bandwidth denial of service against management consoles.", remediation="Restrict management interfaces to trusted admin IPs and configure connection timeouts/WAF limits.", evidence_summary="NSE http-slowloris-check", evidence_content=f"port={svc.port}", compliance=ComplianceMapping(cwe=["CWE-400"])))
    if svc.metadata.get("cve_2011_3192_vulnerable"):
        extra.append(_build_finding(asset, svc, rule_id="PROTO-DOS-002", title="Apache Byte Range Filter DoS (CVE-2011-3192)", severity=Severity.HIGH, description="Nmap http-vuln-cve2011-3192 reported target HTTP service vulnerable to range-header resource exhaustion.", business_impact="Service unavailability on critical NAS/web management interfaces.", remediation="Patch firmware/Apache and restrict management access to admin VLANs.", evidence_summary="NSE http-vuln-cve2011-3192", evidence_content=f"port={svc.port}", compliance=ComplianceMapping(cwe=["CWE-400"])))
    if svc.metadata.get("rdp_legacy_encryption"):
        extra.append(_build_finding(asset, svc, rule_id="PROTO-RDP-002", title="RDP Exposes Legacy Encryption Modes (RC4 / No NLA)", severity=Severity.LOW, description="RDP supports legacy Native RDP/RC4 security layers without enforcing NLA exclusively.", business_impact="Weakens pre-authentication resistance and permits downgrade attacks.", remediation="Enforce NLA/CredSSP exclusively and High encryption level via GPO.", evidence_summary="NSE rdp-enum-encryption", evidence_content=str(svc.metadata.get("rdp_enum_encryption", ""))[:200], compliance=ComplianceMapping(cwe=["CWE-327"])))
    if svc.metadata.get("http_trace_enabled"):
        extra.append(_build_finding(asset, svc, rule_id="PROTO-HTTP-TRACE-001", title="HTTP TRACE Method Enabled", severity=Severity.LOW, description="Web server echoes requests via HTTP TRACE (Cross-Site Tracing exposure).", business_impact="May assist XST or header disclosure attacks.", remediation="Disable HTTP TRACE via IIS Request Filtering / Apache TraceEnable off.", evidence_summary="NSE http-methods TRACE", evidence_content=f"port={svc.port}", compliance=ComplianceMapping(cwe=["CWE-693"])))
    exposed_port_map = {
        3306: ("PROTO-DB-3306", "MySQL Database Port Exposed (3306/TCP)", Severity.HIGH, "Restrict TCP/3306 to authorized app hosts only and disable remote root."),
        5985: ("PROTO-MGMT-5985", "WinRM Over Unencrypted HTTP Exposed (5985/TCP)", Severity.MEDIUM, "Restrict WinRM to jump hosts and migrate to WinRM HTTPS (5986)."),
        47001: ("PROTO-MGMT-47001", "WinRM Listener Exposed (47001/TCP)", Severity.MEDIUM, "Restrict WinRM ports to trusted management VLANs."),
        2179: ("PROTO-MGMT-2179", "Hyper-V VMRDP Management Port Exposed (2179/TCP)", Severity.MEDIUM, "Restrict Hyper-V VMRDP access strictly to Tier-0 management subnets."),
        135: ("PROTO-RPC-135", "MSRPC Endpoint Mapper Exposed (135/TCP)", Severity.LOW, "Restrict RPC ports to internal management/domain segments."),
        9999: ("PROTO-LIC-9999", "Unauthenticated License/Web Service Exposed (9999/TCP)", Severity.HIGH, "Bind TallyPrime/Abyss license server to localhost or isolated VLAN."),
        9877: ("PROTO-MGMT-9877", "Backup Management Interface Exposed (9877/TCP)", Severity.HIGH, "Restrict backup console access (e.g. Acronis) to admin VLAN."),
        27000: ("PROTO-LIC-27000", "FlexLM License Manager Exposed (27000/TCP)", Severity.LOW, "Restrict FlexLM TCP/27000 via firewall rules and patch vendor daemon."),
        110: ("PROTO-MAIL-110", "Unencrypted POP3 Mail Port Exposed (110/TCP)", Severity.LOW, "Disable POP3 (110) and enforce POP3S (995)."),
        143: ("PROTO-MAIL-143", "Unencrypted IMAP Mail Port Exposed (143/TCP)", Severity.LOW, "Disable IMAP (143) and enforce IMAPS (993)."),
        30001: ("PROTO-MGMT-30001", "Controller HTTP Management Interface Exposed (30001/TCP)", Severity.HIGH, "Enforce HTTPS/TLS and restrict controller UI to management VLAN."),
    }
    if svc.port in exposed_port_map:
        rid, title, sev, rem = exposed_port_map[svc.port]
        extra.append(_build_finding(asset, svc, rule_id=rid, title=title, severity=sev, description=f"Network service port {svc.port}/tcp is exposed beyond isolated management boundaries.", business_impact="Expands internal attack surface for brute-force, interception, or lateral movement.", remediation=rem, evidence_summary=f"Open port {svc.port}", evidence_content=f"port={svc.port} service={svc.service_name} banner={svc.banner[:120]}", compliance=ComplianceMapping(cwe=["CWE-200" if svc.port in {9999, 27000} else ("CWE-319" if svc.port in {110, 143, 5985, 30001} else "CWE-16")])))
    return extra


def audit_fleet_firmware_and_vlan(assets: list[AssetRecord]) -> list[dict[str, str]]:
    """Offline check for active VLAN 1 access ports, missing syslog, and same-model firmware drift."""
    warnings: list[dict[str, str]] = []
    by_model: dict[str, dict[str, list[str]]] = {}
    for a in assets:
        if a.config_facts.get("vlan_1_active_access_ports"):
            warnings.append({"asset": a.ip, "rule_id": "NET-VLAN-001", "severity": "Medium", "message": f"Host {a.ip} has active untagged access ports on default VLAN 1."})
        if a.config_facts.get("syslog_configured") is False:
            warnings.append({"asset": a.ip, "rule_id": "NET-LOG-001", "severity": "Medium", "message": f"Device {a.ip} has no external syslog server configured."})
        if a.model and a.firmware_version:
            by_model.setdefault(a.model, {}).setdefault(a.firmware_version, []).append(a.ip)
    for model, ver_map in by_model.items():
        if len(ver_map) > 1:
            warnings.append({"asset": model, "rule_id": "NET-FW-DRIFT", "severity": "High", "message": f"Firmware drift on model '{model}': { {k: len(v) for k, v in ver_map.items()} }."})
    return warnings


def register_builtin_adapters() -> None:
    """Register all built-in safe protocol adapters once."""
    adapters = [
        ProtocolAdapter("telnet", "Telnet", frozenset({23}), frozenset({"telnet"}), "Read-only metadata", _eval_telnet),
        ProtocolAdapter("ftp_tftp", "FTP/TFTP", frozenset({21, 69}), frozenset({"ftp", "tftp"}), "Read-only metadata", _eval_ftp_tftp),
        ProtocolAdapter("http", "HTTP/HTTPS", frozenset({80, 443, 5000, 8000, 8006, 8080, 8443, 10443, 4444}), frozenset({"http", "https", "http-alt", "http-proxy", "https-alt"}), "Read-only headers", _eval_http),
        ProtocolAdapter("tls", "TLS/PKI", frozenset({443, 465, 636, 993, 995, 8006, 8443, 10443}), frozenset({"https", "ldaps", "ssl", "tls"}), "Read-only cert/handshake", _eval_tls),
        ProtocolAdapter("snmp", "SNMP", frozenset({161, 162}), frozenset({"snmp"}), "Metadata only (no default guessing)", _eval_snmp),
        ProtocolAdapter("ssh", "SSH", frozenset({22}), frozenset({"ssh"}), "Banner/zone check", _eval_ssh),
        ProtocolAdapter("printing", "IPP/JetDirect/LPD", frozenset({515, 631, 9100}), frozenset({"ipp", "jetdirect", "lpd"}), "No print docs accessed", _eval_printing),
        ProtocolAdapter("surveillance", "RTSP/ONVIF/RTMP", frozenset({554, 1935, 3702, 8000, 37777}), frozenset({"rtsp", "rtmp", "onvif", "ws-discovery", "hikvision-sdk", "dahua-dvr"}), "No live video extracted", _eval_surveillance),
        ProtocolAdapter("biometric", "Biometric Vendor TCP", frozenset({4370}), frozenset({"zkteco", "biometric"}), "Zero device commands sent", _eval_biometric),
        ProtocolAdapter("smb_ldap_smtp", "SMB/LDAP/SMTP", frozenset({25, 139, 389, 445}), frozenset({"smb", "netbios-ssn", "ldap", "smtp"}), "Metadata only", _eval_smb_ldap_smtp),
        ProtocolAdapter("dns_ntp", "DNS/NTP", frozenset({53, 123}), frozenset({"dns", "domain", "ntp"}), "Config/metadata only", _eval_dns_ntp),
        ProtocolAdapter("oob_remote_storage", "IPMI/RDP/VNC/NFS/iSCSI", frozenset({623, 2049, 3260, 3389, 5900, 3306, 5985, 47001, 2179, 135, 9999, 9877, 27000, 110, 143, 30001}), frozenset({"ipmi", "nfs", "iscsi", "rdp", "vnc", "mysql", "wsman", "pop3", "imap"}), "Metadata only", _eval_oob_remote_storage),
    ]
    for adapter in adapters:
        GLOBAL_PROTOCOL_REGISTRY.register(adapter)


register_builtin_adapters()


def run_protocol_assessments(asset: AssetRecord) -> list[FindingRecord]:
    """Run all matching safe protocol adapters for an asset."""
    findings: list[FindingRecord] = []
    seen_ids: set[str] = set()
    for svc in asset.services:
        for adapter in GLOBAL_PROTOCOL_REGISTRY.match_adapters(svc):
            for f in adapter.evaluator(asset, svc):
                if f.finding_id not in seen_ids:
                    findings.append(f)
                    seen_ids.add(f.finding_id)
    return findings
