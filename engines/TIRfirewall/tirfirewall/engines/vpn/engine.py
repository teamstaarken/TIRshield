"""VPN security engine (Module M09): IPsec IKEv1/v2, crypto, PFS, Aggressive Mode, PSK indicators, SSL-VPN."""

from __future__ import annotations

from tirfirewall.core.constants import (
    BROKEN_CIPHERS,
    LEGACY_DH_GROUPS,
    WEAK_DH_GROUPS,
    WEAK_HASHES,
    RiskDomain,
    Severity,
)
from tirfirewall.core.finding import Finding, VpnExposureEntry
from tirfirewall.core.models import NormalizedFirewallConfig


def _mk(
    norm: NormalizedFirewallConfig,
    check_id: str,
    title: str,
    severity: Severity,
    target: str,
    obs: str,
    ev: str,
    impact: str,
    rec: str,
    cwe: str = "CWE-327",
) -> Finding:
    return Finding(
        check_id=check_id,
        module_id="M09",
        title=title,
        asset_id=norm.asset.asset_id,
        asset_hostname=norm.asset.hostname,
        asset_vendor=norm.asset.vendor,
        asset_model=norm.asset.model or norm.asset.platform,
        asset_ip=norm.asset.management_ip,
        target=target,
        severity=severity,
        risk_domain=RiskDomain.CRYPTOGRAPHY,
        cwe=cwe,
        iso27001_references=["ISO 27001:2022 A.8.24"],
        observation=obs,
        technical_evidence=ev,
        security_impact=impact,
        business_impact="VPN tunnel confidentiality/authenticity degradation risks unauthorized internal network entry.",
        recommendation=rec,
        remediation_priority="P1 - Immediate" if severity in (Severity.CRITICAL, Severity.HIGH) else "P2 - Scheduled",
    )


def analyze_vpn_security(norm: NormalizedFirewallConfig) -> tuple[list[Finding], list[VpnExposureEntry]]:
    """Assess IPsec/SSL-VPN crypto, mismatches, CRL/OCSP, and build remote-access exposure matrix."""
    findings: list[Finding] = []
    matrix: list[VpnExposureEntry] = []

    for vpn in norm.vpn_tunnels:
        if not vpn.enabled:
            continue

        # VPN-001: IKEv1 Aggressive Mode with PSK (offline crackable!)
        if vpn.ike_version == "ikev1" and vpn.ike_mode == "aggressive":
            sev = Severity.HIGH if (vpn.auth_method or "").lower() in ("psk", "pre-share", "unknown", "") else Severity.MEDIUM
            findings.append(_mk(
                norm, "VPN-001", f"IKEv1 Aggressive Mode Enabled ({vpn.name})", sev,
                f"vpn_agg:{vpn.name}",
                f"Tunnel '{vpn.name}' uses IKEv1 Aggressive Mode ({vpn.auth_method or 'unknown auth'}).",
                f"tunnel={vpn.name}, ike_version=ikev1, mode=aggressive, auth={vpn.auth_method}",
                "Transmits unsalted/hashed PSK authenticator in cleartext during handshake, enabling offline cracking (ike-scan).",
                "Migrate to IKEv2 with certificate or EAP/MFA authentication; at minimum disable Aggressive Mode.",
                cwe="CWE-326",
            ))
        elif vpn.ike_version == "ikev1":
            findings.append(_mk(
                norm, "VPN-002", f"Legacy IKEv1 Protocol in Use ({vpn.name})", Severity.LOW,
                f"vpn_ikev1:{vpn.name}",
                f"Tunnel '{vpn.name}' still uses legacy IKEv1 rather than IKEv2.",
                f"tunnel={vpn.name}, ike_version=ikev1",
                "IKEv1 lacks modern efficiency, NAT-T resilience, and cryptographic agility of IKEv2.",
                "Upgrade tunnel negotiation to IKEv2 (RFC 7296) with AEAD ciphers (AES-GCM-256).",
            ))

        # VPN-003: Broken encryption algorithms (DES/3DES/RC4/Blowfish/NULL)
        all_encs = [c.lower() for c in (*vpn.phase1_encryption, *vpn.phase2_encryption, *vpn.weak_ciphers)]
        broken = sorted({c for c in all_encs if c in BROKEN_CIPHERS})
        if broken:
            findings.append(_mk(
                norm, "VPN-003", f"Weak/Broken VPN Encryption Algorithm ({vpn.name})", Severity.HIGH,
                f"vpn_enc:{vpn.name}",
                f"Tunnel '{vpn.name}' permits broken/deprecated cipher(s): {', '.join(broken)}.",
                f"tunnel={vpn.name}, phase1_enc={vpn.phase1_encryption}, phase2_enc={vpn.phase2_encryption}",
                "Vulnerable to Sweet32 (3DES 64-bit block birthday attack) or trivial cryptanalysis (DES/NULL).",
                "Enforce AES-256-GCM (or AES-256-CBC with SHA-256/384 HMAC) and remove DES/3DES/RC4/NULL.",
            ))

        # VPN-004: Weak integrity / PRF hashes (MD5/SHA-1)
        all_hashes = [h.lower() for h in (*vpn.phase1_integrity, *vpn.phase2_integrity)]
        weak_h = sorted({h for h in all_hashes if h in WEAK_HASHES})
        if weak_h:
            findings.append(_mk(
                norm, "VPN-004", f"Deprecated VPN Integrity Algorithm ({vpn.name})", Severity.MEDIUM,
                f"vpn_hash:{vpn.name}",
                f"Tunnel '{vpn.name}' permits deprecated hash/integrity algorithm(s): {', '.join(weak_h)}.",
                f"tunnel={vpn.name}, phase1_int={vpn.phase1_integrity}, phase2_int={vpn.phase2_integrity}",
                "MD5 and SHA-1 are cryptographically deprecated for collision resistance.",
                "Use SHA-256, SHA-384, or AEAD (AES-GCM) integrity.",
                cwe="CWE-328",
            ))

        # VPN-005: Weak Diffie-Hellman groups / Missing PFS
        all_dh = [str(g).lower() for g in (*vpn.phase1_dh_groups, *vpn.pfs_dh_groups)]
        weak_dh = sorted({g for g in all_dh if g in WEAK_DH_GROUPS})
        legacy_dh = sorted({g for g in all_dh if g in LEGACY_DH_GROUPS})
        if weak_dh:
            findings.append(_mk(
                norm, "VPN-005", f"Weak Diffie-Hellman Group ({vpn.name})", Severity.HIGH,
                f"vpn_dh:{vpn.name}",
                f"Tunnel '{vpn.name}' permits weak DH group(s): {', '.join(weak_dh)}.",
                f"tunnel={vpn.name}, p1_dh={vpn.phase1_dh_groups}, pfs_dh={vpn.pfs_dh_groups}",
                "Small DH groups (<2048-bit, e.g. DH 1/2/5) are vulnerable to Logjam/discrete-log precomputation.",
                "Enforce DH groups 19, 20, 21 (ECDH) or 15–18 (3072–8192-bit MODP).",
                cwe="CWE-326",
            ))
        elif legacy_dh:
            findings.append(_mk(
                norm, "VPN-005", f"Legacy DH Group 14 Configured ({vpn.name})", Severity.INFORMATIONAL,
                f"vpn_dh14:{vpn.name}",
                f"Tunnel '{vpn.name}' includes DH group 14 (2048-bit MODP); newer CNSA/modern baselines prefer ECDH 19/20 or MODP 15+.",
                f"tunnel={vpn.name}, dh_groups={all_dh}",
                "Adequate today but lower margin than modern ECDH P-256/P-384.",
                "Plan transition to DH group 19/20/21 during scheduled VPN maintenance.",
                cwe="CWE-326",
            ))
        if vpn.vpn_type == "ipsec_s2s" and vpn.pfs_enabled is False:
            findings.append(_mk(
                norm, "VPN-006", f"Perfect Forward Secrecy (PFS) Disabled ({vpn.name})", Severity.MEDIUM,
                f"vpn_pfs:{vpn.name}",
                f"Phase 2 PFS is explicitly disabled on tunnel '{vpn.name}'.",
                f"tunnel={vpn.name}, pfs_enabled=False",
                "Compromise of long-term Phase 1 key material allows retrospective decryption of past Phase 2 traffic.",
                "Enable PFS on all IPsec Phase 2 tunnels using DH group 19/20 or >= 14.",
            ))

        # VPN-007: Excessive SA lifetimes
        if vpn.phase1_lifetime_seconds is not None and vpn.phase1_lifetime_seconds > 86400:
            findings.append(_mk(
                norm, "VPN-007", f"Excessive IKE Phase 1 Lifetime ({vpn.name})", Severity.LOW,
                f"vpn_lt1:{vpn.name}",
                f"Phase 1 key lifetime is {vpn.phase1_lifetime_seconds}s (> 86400s / 24h).",
                f"tunnel={vpn.name}, phase1_lifetime_seconds={vpn.phase1_lifetime_seconds}",
                "Long-lived session keys enlarge exposure window if key material is compromised.",
                "Set Phase 1 lifetime <= 86400s (24h) and Phase 2 <= 28800s (8h; preferred 3600s).",
            ))

        # VPN-008: SSL-VPN weak TLS or missing MFA
        if vpn.vpn_type == "ssl_vpn":
            if vpn.min_tls_version and vpn.min_tls_version in ("1.0", "1.1"):
                findings.append(_mk(
                    norm, "VPN-008", f"SSL-VPN Allows Deprecated TLS {vpn.min_tls_version}", Severity.HIGH,
                    f"sslvpn_tls:{vpn.name}",
                    f"SSL-VPN portal accepts TLS {vpn.min_tls_version}.",
                    f"ssl_vpn={vpn.name}, min_tls={vpn.min_tls_version}",
                    "Deprecated TLS versions risk downgrade attacks on public-facing remote access portal.",
                    "Set minimum SSL-VPN protocol to TLS 1.2 or 1.3.",
                    cwe="CWE-326",
                ))
            if vpn.mfa_enabled is False:
                findings.append(_mk(
                    norm, "VPN-009", "SSL-VPN MFA Disabled", Severity.CRITICAL,
                    f"sslvpn_mfa:{vpn.name}",
                    "Remote-access SSL-VPN does not enforce multi-factor authentication.",
                    f"ssl_vpn={vpn.name}, mfa_enabled=False",
                    "Remote access VPN without MFA is a top initial-access vector for ransomware operators.",
                    "Enforce MFA for all remote-access VPN users immediately.",
                    cwe="CWE-308",
                ))
            if vpn.split_tunnel_enabled is True:
                findings.append(_mk(
                    norm, "VPN-010", "Remote-Access VPN Split Tunneling Enabled", Severity.MEDIUM,
                    f"sslvpn_split:{vpn.name}",
                    "Split tunneling is enabled on remote-access VPN.",
                    f"ssl_vpn={vpn.name}, split_tunnel_enabled=True",
                    "Endpoints simultaneously connect to untrusted internet and corporate network, bypassing firewall inspection.",
                    "Use full-tunnel routing (or strictly audited split-include with endpoint EDR/DLP controls).",
                    cwe="CWE-284",
                ))

        # VPN-011: Certificate hygiene
        if vpn.certificate_expired is True:
            findings.append(_mk(
                norm, "VPN-011", f"Expired VPN Certificate ({vpn.name})", Severity.HIGH,
                f"vpn_cert_exp:{vpn.name}",
                f"Certificate '{vpn.certificate_name}' used by tunnel '{vpn.name}' is expired.",
                f"cert={vpn.certificate_name}, expired=True",
                "Breaks trust validation and can cause sudden tunnel outage or bypass habits.",
                "Renew and deploy valid CA-signed certificate.",
                cwe="CWE-298",
            ))
        if vpn.certificate_self_signed is True:
            findings.append(_mk(
                norm, "VPN-011", f"Self-Signed Certificate on VPN ({vpn.name})", Severity.MEDIUM,
                f"vpn_cert_ss:{vpn.name}",
                f"Tunnel '{vpn.name}' uses a self-signed certificate.",
                f"cert={vpn.certificate_name}, self_signed=True",
                "Weakens identity verification and increases MitM acceptance risk.",
                "Replace with enterprise PKI or publicly trusted CA certificate.",
                cwe="CWE-295",
            ))

        # VPN-012: Weak PSK indicator (without exposing secret!)
        if vpn.psk_indicator and vpn.psk_indicator.is_weak_scheme:
            findings.append(_mk(
                norm, "VPN-012", f"Weak VPN Pre-Shared Key Quality ({vpn.name})", Severity.HIGH,
                f"vpn_psk:{vpn.name}",
                f"Pre-shared key metadata indicates weak entropy/length ({vpn.psk_indicator.length_bucket}, {vpn.psk_indicator.entropy_class}). Secret redacted.",
                f"tunnel={vpn.name}, psk_metadata_only=length:{vpn.psk_indicator.length_bucket}, entropy:{vpn.psk_indicator.entropy_class}",
                "Weak PSKs are vulnerable to offline cracking if captured.",
                "Rotate to >= 24-character CSPRNG PSK or migrate to certificate authentication.",
                cwe="CWE-521",
            ))

        # --- Gap 9 Additional Checks: P1/P2 Mismatch, CRL/OCSP, VPN-to-VPN, Logging, Exposure Matrix ---
        if vpn.phase1_phase2_mismatch is True or (
            vpn.phase1_encryption and vpn.phase2_encryption
            and not set(c.lower()[:6] for c in vpn.phase1_encryption) & set(c.lower()[:6] for c in vpn.phase2_encryption)
            and any(c.lower() in BROKEN_CIPHERS for c in vpn.phase2_encryption)
        ):
            findings.append(_mk(
                norm, "VPN-013", f"Phase 1 / Phase 2 Cryptographic Strength Mismatch ({vpn.name})", Severity.MEDIUM,
                f"vpn_mismatch:{vpn.name}",
                f"Tunnel '{vpn.name}' shows mismatched Phase 1 ({vpn.phase1_encryption}) vs Phase 2 ({vpn.phase2_encryption}) crypto posture.",
                f"p1={vpn.phase1_encryption}, p2={vpn.phase2_encryption}",
                "Strong Phase 1 negotiation does not protect data plane if Phase 2 falls back to weaker ciphers.",
                "Align both Phase 1 and Phase 2 to consistent AEAD suites (AES-256-GCM).",
            ))

        if vpn.auth_method and "cert" in vpn.auth_method.lower() and vpn.crl_ocsp_configured is False:
            findings.append(_mk(
                norm, "VPN-014", f"Certificate Revocation (CRL/OCSP) Disabled ({vpn.name})", Severity.MEDIUM,
                f"vpn_revocation:{vpn.name}",
                f"Certificate-authenticated tunnel '{vpn.name}' does not check CRL/OCSP revocation.",
                f"auth={vpn.auth_method}, crl_ocsp_configured=False",
                "Revoked or compromised client/peer certificates continue authenticating until expiry.",
                "Enable OCSP/CRL checking with controlled fail behavior.",
                cwe="CWE-299",
            ))

        if vpn.vpn_to_vpn_allowed is True:
            findings.append(_mk(
                norm, "VPN-015", f"Unrestricted VPN-to-VPN Hairpinning Allowed ({vpn.name})", Severity.MEDIUM,
                f"vpn_to_vpn:{vpn.name}",
                f"Tunnel '{vpn.name}' permits direct VPN-to-VPN transit without explicit segmentation.",
                "vpn_to_vpn_allowed=True",
                "Compromised branch or remote endpoint can pivot laterally across other connected VPN sites.",
                "Disable implicit VPN-to-VPN forwarding and enforce explicit least-privilege inter-site rules.",
                cwe="CWE-284",
            ))

        if vpn.logging_enabled is False:
            findings.append(_mk(
                norm, "VPN-016", f"VPN Tunnel Logging Disabled ({vpn.name})", Severity.MEDIUM,
                f"vpn_nolog:{vpn.name}",
                f"Audit/event logging is disabled on VPN tunnel '{vpn.name}'.",
                f"tunnel={vpn.name}, logging_enabled=False",
                "VPN authentication failures, tunnel drops, and remote logins lack forensic trail.",
                "Enable VPN authentication and tunnel state logging forwarding to SIEM.",
                cwe="CWE-778",
            ))

        # --- 2026/2027 Post-Quantum Cryptography (PQC) Readiness (VPN-017 / VPN-018) ---
        if vpn.vpn_type in ("ipsec_s2s", "ipsec_ra") and not vpn.pqc_ppk_configured and not vpn.pqc_hybrid_kem:
            findings.append(_mk(
                norm, "VPN-017", f"Post-Quantum Readiness: No PPK/Hybrid ML-KEM Configured ({vpn.name})", Severity.INFORMATIONAL,
                f"vpn_pqc_hndl:{vpn.name}",
                f"IPsec tunnel '{vpn.name}' does not show RFC 8784 Post-Quantum Pre-Shared Key (PPK) or hybrid ML-KEM key exchange.",
                f"tunnel={vpn.name}, ike={vpn.ike_version}, pqc_ppk={vpn.pqc_ppk_configured}, hybrid_kem={vpn.pqc_hybrid_kem}",
                "Long-lived sensitive traffic captured today faces Harvest-Now-Decrypt-Later (HNDL) quantum risk.",
                "Track vendor firmware roadmap for RFC 8784 PPK / RFC 9370 ML-KEM hybrid IKEv2 exchange (prioritize AES-256-GCM + SHA-384+ today).",
                cwe="CWE-327",
            ))
        if (vpn.certificate_key_bits is not None and vpn.certificate_key_bits < 3072) or any(
            c.lower() in ("aes128-cbc", "aes256-cbc", "aes128") for c in all_encs
        ):
            findings.append(_mk(
                norm, "VPN-018", f"Crypto Agility / PQC Transition Gap ({vpn.name})", Severity.LOW,
                f"vpn_pqc_trans:{vpn.name}",
                f"Tunnel '{vpn.name}' uses legacy CBC cipher suites or sub-3072-bit asymmetric key ({vpn.certificate_key_bits} bits).",
                f"tunnel={vpn.name}, p1_enc={vpn.phase1_encryption}, cert_key_bits={vpn.certificate_key_bits}",
                "Provides reduced margin under CNSA 2.0 / modern NIST transition baselines.",
                "Transition to AEAD AES-256-GCM and >= 3072-bit RSA or P-384 ECDSA certificates while planning ML-DSA/ML-KEM migration.",
                cwe="CWE-326",
            ))

        if vpn.vpn_type in ("ssl_vpn", "ipsec_ra", "openvpn", "wireguard") or vpn.allowed_users_or_groups or vpn.reachable_internal_networks:
            reach = list(vpn.reachable_internal_networks)
            if not reach:
                # Infer reachable destinations from VPN-source firewall rules
                for r in norm.rules:
                    if r.enabled and r.action == "allow" and any("vpn" in z.lower() for z in r.source_zones):
                        reach.extend(r.destination_addresses[:3])
            risk_lvl = Severity.CRITICAL if vpn.mfa_enabled is False else (
                Severity.HIGH if (vpn.split_tunnel_enabled or any("0.0.0.0/0" in x or x.lower() == "any" for x in reach)) else Severity.MEDIUM
            )
            matrix.append(VpnExposureEntry(
                tunnel_name=vpn.name,
                vpn_type=vpn.vpn_type,
                user_groups=vpn.allowed_users_or_groups or ["(all_vpn_users / unspecified)"],
                reachable_networks=list(dict.fromkeys(reach)) or ["(review firewall policy manually)"],
                mfa_enabled=vpn.mfa_enabled,
                split_tunnel_enabled=vpn.split_tunnel_enabled,
                risk_level=risk_lvl,
            ))

    return findings, matrix
