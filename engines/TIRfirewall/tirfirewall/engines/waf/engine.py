"""Dedicated WAF security assessment engine (F5 BIG-IP Advanced WAF profile)."""

from __future__ import annotations

from tirfirewall.core.constants import RiskDomain, Severity
from tirfirewall.core.finding import Finding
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
    cwe: str = "CWE-693",
) -> Finding:
    return Finding(
        check_id=check_id,
        module_id="M04",
        title=title,
        asset_id=norm.asset.asset_id,
        asset_hostname=norm.asset.hostname,
        asset_vendor=norm.asset.vendor,
        asset_model=norm.asset.model or norm.asset.platform,
        target=target,
        severity=severity,
        risk_domain=RiskDomain.WAF,
        cwe=cwe,
        observation=obs,
        technical_evidence=ev,
        security_impact=impact,
        business_impact="Exposed web applications face higher risk of OWASP Top 10 exploitation, bots, and data theft.",
        recommendation=rec,
        remediation_priority="P1 - Immediate" if severity in (Severity.CRITICAL, Severity.HIGH) else "P2 - Scheduled",
    )


def analyze_waf(norm: NormalizedFirewallConfig) -> list[Finding]:
    """Assess WAF virtual servers, enforcement modes, signatures, bot/DoS, CSRF, TLS, and logging."""
    findings: list[Finding] = []
    if norm.waf is None:
        return findings

    waf = norm.waf
    for vs in waf.virtual_servers:
        if not vs.enabled:
            continue
        if not vs.waf_policy:
            findings.append(_mk(
                norm, "WAF-001", f"Virtual Server Missing WAF Policy ({vs.name})", Severity.HIGH,
                f"vs_no_policy:{vs.name}",
                f"Virtual server '{vs.name}' ({vs.destination}) has no ASM/AWAF security policy attached.",
                f"virtual_server={vs.name}, destination={vs.destination}, waf_policy=None",
                "Application traffic bypasses L7 OWASP attack inspection completely.",
                "Attach an active blocking AWAF security policy to this virtual server.",
            ))
        if vs.min_tls_version and vs.min_tls_version in ("1.0", "1.1"):
            findings.append(_mk(
                norm, "WAF-002", f"Weak TLS {vs.min_tls_version} on Virtual Server ({vs.name})", Severity.MEDIUM,
                f"vs_tls:{vs.name}",
                f"Client SSL profile for '{vs.name}' permits TLS {vs.min_tls_version}.",
                f"vs={vs.name}, ssl_profile={vs.ssl_profile_client}, min_tls={vs.min_tls_version}",
                "Allows legacy TLS protocol negotiation and fails modern compliance mandates.",
                "Disable TLS 1.0/1.1 and enforce TLS 1.2+ with AEAD cipher suites.",
                cwe="CWE-326",
            ))
        if vs.port == 80 and not vs.ssl_profile_client:
            findings.append(_mk(
                norm, "WAF-003", f"Plaintext HTTP Virtual Server Without TLS ({vs.name})", Severity.MEDIUM,
                f"vs_http:{vs.name}",
                f"Virtual server '{vs.name}' listens on port 80 without client SSL profile.",
                f"vs={vs.name}, port=80, ssl_profile_client=None",
                "Credentials, session cookies, and API payloads could be exposed unless strictly redirecting to HTTPS.",
                "Verify HTTP strictly performs 301 redirect to HTTPS or terminate TLS 1.2/1.3.",
                cwe="CWE-319",
            ))
        if not vs.logging_profiles:
            findings.append(_mk(
                norm, "WAF-004", f"Virtual Server Missing WAF Logging Profile ({vs.name})", Severity.MEDIUM,
                f"vs_nolog:{vs.name}",
                f"Virtual server '{vs.name}' has no security/request logging profile attached.",
                f"vs={vs.name}, logging_profiles=[]",
                "Web attack attempts and blocked requests will not be exported to SIEM.",
                "Attach a remote-logging AWAF profile forwarding blocked and illegal requests to SIEM.",
                cwe="CWE-778",
            ))

    for pol in waf.policies:
        if not pol.enabled:
            continue
        if pol.enforcement_mode == "transparent":
            findings.append(_mk(
                norm, "WAF-005", f"WAF Policy in Transparent (Detect-Only) Mode ({pol.name})", Severity.HIGH,
                f"pol_transparent:{pol.name}",
                f"Security policy '{pol.name}' is set to 'transparent' mode rather than 'blocking'.",
                f"policy={pol.name}, enforcement_mode=transparent",
                "SQLi, XSS, SSRF, and RCE payloads are logged but NOT blocked.",
                "Review false positives and promote policy enforcement mode to 'blocking'.",
            ))
        if pol.signature_staging_enabled is True:
            findings.append(_mk(
                norm, "WAF-006", f"Attack Signature Staging Enabled ({pol.name})", Severity.MEDIUM,
                f"pol_staging:{pol.name}",
                f"Policy '{pol.name}' keeps attack signatures in staging mode.",
                f"policy={pol.name}, signature_staging_enabled=True",
                "Newly released exploit signatures only alert instead of actively blocking attacks.",
                "Define a short staging SLA (e.g., 7 days) and enforce validated signatures.",
            ))
        if pol.bot_defense_enabled is False:
            findings.append(_mk(
                norm, "WAF-007", f"Bot Defense Disabled ({pol.name})", Severity.MEDIUM,
                f"pol_bot:{pol.name}",
                f"Bot defense is disabled on WAF policy '{pol.name}'.",
                f"policy={pol.name}, bot_defense_enabled=False",
                "Increases exposure to credential stuffing, scraping, and automated vulnerability scanners.",
                "Enable Bot Defense profile tailored to application traffic.",
            ))
        if pol.dos_protection_enabled is False:
            findings.append(_mk(
                norm, "WAF-008", f"Application DoS Protection Disabled ({pol.name})", Severity.MEDIUM,
                f"pol_dos:{pol.name}",
                f"DoS protection is disabled on WAF policy '{pol.name}'.",
                f"policy={pol.name}, dos_protection_enabled=False",
                "Application remains exposed to L7 HTTP flood/slowloris exhaustion.",
                "Enable L7 DoS protection with TPS/behavioral thresholds.",
            ))
        if pol.csrf_protection_enabled is False:
            findings.append(_mk(
                norm, "WAF-009", f"CSRF Protection Disabled ({pol.name})", Severity.LOW,
                f"pol_csrf:{pol.name}",
                f"CSRF protection is disabled on WAF policy '{pol.name}'.",
                f"policy={pol.name}, csrf_protection_enabled=False",
                "Weakens defense-in-depth for state-changing authenticated web requests.",
                "Enable CSRF protection if applications lack robust anti-CSRF tokens/SameSite cookies.",
                cwe="CWE-352",
            ))
        if pol.cookie_encryption_enabled is False:
            findings.append(_mk(
                norm, "WAF-010", f"ASM Cookie Integrity/Encryption Not Enforced ({pol.name})", Severity.LOW,
                f"pol_cookie:{pol.name}",
                f"Policy '{pol.name}' does not enforce WAF cookie protection/encryption.",
                f"policy={pol.name}, cookie_encryption_enabled=False",
                "Application cookies may be tampered with if not independently protected.",
                "Enable cookie tampering/encryption protection for sensitive session cookies.",
                cwe="CWE-315",
            ))
        if pol.logging_enabled is False:
            findings.append(_mk(
                norm, "WAF-011", f"WAF Policy Logging Disabled ({pol.name})", Severity.HIGH,
                f"pol_nolog:{pol.name}",
                f"Logging is disabled for AWAF policy '{pol.name}'.",
                f"policy={pol.name}, logging_enabled=False",
                "Prevents SOC visibility into web attacks and incident forensics.",
                "Enable policy request logging for illegal/blocked (and sampled allowed) traffic.",
                cwe="CWE-778",
            ))
    if waf.signature_auto_update is False:
        findings.append(_mk(
            norm, "WAF-012", "Automatic WAF Signature Updates Disabled", Severity.MEDIUM,
            "sig_autoupdate",
            "Automatic attack-signature updates are disabled.",
            "signature_auto_update=False",
            "WAF protection lags behind newly disclosed CVEs and exploit signatures.",
            "Enable scheduled automatic signature updates with staging validation workflow.",
        ))

    return findings
