"""M27: Advanced RADIUS & Authentication Infrastructure Assessment (non-disclosing secret & PKI checks)."""

from __future__ import annotations

import time
from typing import Any

from ..core.models import (
    DetectionMethod,
    EngagementRecord,
    EvidenceLevel,
    Finding,
    FindingCategory,
    ModuleExecutionResult,
    ModuleExecutionStatus,
    Severity,
)
from .base import BaseWirelessModule

_WEAK_SHARED_SECRET_HINTS = {"testing123", "secret", "radius", "password", "cisco", "cisco123", "default", "admin", "123456"}
_INSECURE_EAP_METHODS = {"LEAP", "EAP-MD5", "EAP-GTC-UNENCAPSULATED", "PEAP-NO-TLS-VERIFY"}


class RADIUSAuthInfrastructureModule(BaseWirelessModule):
    """M27: Deep enterprise RADIUS/AAA, NAS client, shared-secret hygiene, RadSec, PKI & lockout assessment."""

    module_id = "M27"
    module_name = "Advanced RADIUS & Authentication Infrastructure Assessment"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        radius_config: dict[str, Any] | None = None,
        controller_snapshot: dict[str, Any] | None = None,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        cfg: dict[str, Any] = dict(radius_config or {})
        if controller_snapshot:
            cfg.setdefault("radius_servers", controller_snapshot.get("radius_servers", []))
            cfg.setdefault("radius_clients", controller_snapshot.get("radius_clients", []))
            cfg.setdefault("aaa_policy", controller_snapshot.get("aaa_policy", {}))
            cfg.setdefault("certificates", controller_snapshot.get("certificates", []))

        servers: list[dict[str, Any]] = list(cfg.get("radius_servers", []))
        clients: list[dict[str, Any]] = list(cfg.get("radius_clients", []))
        aaa_pol: dict[str, Any] = dict(cfg.get("aaa_policy", {}))
        certs: list[dict[str, Any]] = list(cfg.get("certificates", []))

        findings: list[Finding] = []
        assets_count = len(servers) + len(clients) + len(certs) + (1 if aaa_pol else 0)
        if assets_count == 0:
            ev = self.create_evidence(
                engagement=engagement,
                evidence_type="radius_infrastructure_audit",
                title="M27 RADIUS & AAA Infrastructure Assessment",
                content={"status": "not_applicable", "reason": "No RADIUS/AAA/PKI snapshot supplied."},
                detection_method=DetectionMethod.CONFIG_INSPECTION,
                filename_hint="m27_radius_auth.json",
            )
            res = ModuleExecutionResult(
                module_id=self.module_id,
                module_name=self.module_name,
                engagement_id=engagement.engagement_id,
                status=ModuleExecutionStatus.NOT_APPLICABLE,
                assets_in_scope=0,
                assets_tested=0,
                coverage_pct=0.0,
                execution_reason="No RADIUS server, NAS client, or EAP-TLS certificate telemetry supplied.",
                detection_tiers_used=[DetectionMethod.CONFIG_INSPECTION],
                evidence_items=[ev],
                summary="M27 marked NOT_APPLICABLE: zero RADIUS/AAA infrastructure inputs supplied.",
                duration_ms=int((time.monotonic() - t0) * 1000),
            )
            self.persist_result(res)
            return res

        # 1. Server Redundancy & Availability
        if len(servers) == 1:
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M27-RADIUS-NO-REDUNDANCY",
                    title="Single RADIUS Authentication Server Configured (No Failover Redundancy)",
                    affected_asset=f"RADIUS Server {servers[0].get('host', 'Primary')}",
                    ip_address=str(servers[0].get("host", "")),
                    affected_component="RADIUS High Availability",
                    evidence=f"Only 1 RADIUS server defined ({servers[0].get('host')}); secondary failover missing.",
                    description="Enterprise 802.1X authentication fails entirely if the sole RADIUS node becomes unreachable.",
                    impact="Campus-wide enterprise Wi-Fi authentication outage during server patching or failure.",
                    poc="Inspect controller AAA RADIUS server group count.",
                    remediation="Deploy active/active or active/standby secondary RADIUS nodes with dead-timer failover.",
                    severity_override=Severity.MEDIUM,
                    category=FindingCategory.OPERATIONAL_WEAKNESS,
                    cwe="CWE-693",
                    detection_method=DetectionMethod.CONFIG_INSPECTION,
                    evidence_level=EvidenceLevel.E2,
                )
            )

        for srv in servers:
            host = str(srv.get("host", "radius"))
            proto = str(srv.get("protocol", "RADIUS_UDP")).upper()
            radsec = bool(srv.get("radsec_enabled") or srv.get("tls_enabled") or "TLS" in proto or "RADSEC" in proto)
            msg_auth = srv.get("message_authenticator_enforced")
            if not radsec and msg_auth is False:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M27-RADSEC-AND-BLASTRADIUS",
                        title=f"RADIUS Node ({host}) Lacks RadSec (TLS) & Blast-RADIUS Message-Authenticator Protection",
                        affected_asset=f"RADIUS {host}",
                        ip_address=host,
                        affected_component="RADIUS Transport Security (RFC 6614 / CVE-2024-3596)",
                        evidence=f"Server={host}, protocol={proto}, radsec_enabled={radsec}, message_authenticator_enforced={msg_auth}.",
                        description="Legacy UDP RADIUS without RadSec encapsulation or mandatory Message-Authenticator validation exposes Access-Request/Response frames to chosen-prefix MD5 forgery.",
                        impact="Forged Access-Accept responses where an on-path attacker intercepts RADIUS UDP paths.",
                        poc=f"Verify RADIUS transport settings and Message-Authenticator requirement on {host}.",
                        remediation="Deploy RadSec (RADIUS over TLS 1.2/1.3 TCP/2083) or enforce Message-Authenticator on all RADIUS clients/servers.",
                        cve_ids=["CVE-2024-3596"],
                        cvss_vector="CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:L/I:H/A:N",
                        cwe="CWE-328",
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                        evidence_level=EvidenceLevel.E2,
                    )
                )

            if srv.get("accounting_enabled") is False:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M27-RADIUS-NO-ACCOUNTING",
                        title=f"RADIUS Accounting Disabled on Authentication Server ({host})",
                        affected_asset=f"RADIUS {host}",
                        ip_address=host,
                        affected_component="RADIUS Accounting / Audit Trail",
                        evidence=f"accounting_enabled=False on RADIUS server {host}.",
                        description="Missing RADIUS Accounting removes session start/stop IP-to-identity correlation logs.",
                        impact="Degrades incident response attribution and CERT-In/BFSI audit logging.",
                        poc="Audit RADIUS accounting profile configuration.",
                        remediation="Enable RADIUS Accounting (Start/Stop/Interim) and forward logs to central SIEM.",
                        severity_override=Severity.LOW,
                        category=FindingCategory.SECURITY_MISCONFIGURATION,
                        cwe="CWE-778",
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                        evidence_level=EvidenceLevel.E2,
                    )
                )

            if srv.get("dynamic_vlan_enabled") is False:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M27-NO-DYNAMIC-VLAN",
                        title=f"RADIUS Dynamic VLAN Assignment Disabled ({host})",
                        affected_asset=f"RADIUS {host}",
                        ip_address=host,
                        affected_component="RADIUS Tunnel-Private-Group-ID Policy",
                        evidence=f"dynamic_vlan_enabled=False on {host}.",
                        description="Without RADIUS dynamic VLAN override, users/roles land on static SSID VLANs.",
                        impact="Weakens zero-trust role-based network segmentation.",
                        poc="Check AAA override and Tunnel-Type/Tunnel-Private-Group-ID attributes.",
                        remediation="Enable RFC 2868/3580 dynamic VLAN assignment per identity/posture group.",
                        severity_override=Severity.LOW,
                        category=FindingCategory.SECURITY_MISCONFIGURATION,
                        cwe="CWE-284",
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                        evidence_level=EvidenceLevel.E2,
                    )
                )

            # EAP method negotiation policy
            allowed_eap = {str(e).upper() for e in srv.get("allowed_eap_methods", [])}
            bad_eap = sorted(e for e in allowed_eap if any(w in e for w in _INSECURE_EAP_METHODS))
            if bad_eap:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M27-WEAK-EAP-NEGOTIATION",
                        title=f"RADIUS Server ({host}) Permits Weak EAP Negotiation Methods ({', '.join(bad_eap)})",
                        affected_asset=f"RADIUS {host}",
                        ip_address=host,
                        affected_component="EAP Method Policy",
                        evidence=f"allowed_eap_methods={sorted(allowed_eap)} includes deprecated method(s) {bad_eap}.",
                        description="Permitting legacy EAP methods (LEAP, EAP-MD5, unencapsulated GTC) enables credential attacks or downgrade.",
                        impact="Compromise of enterprise 802.1X credentials.",
                        poc=f"Audit RADIUS EAP authentication policy profiles on {host}.",
                        remediation="Restrict permitted EAP methods strictly to EAP-TLS (or PEAP/EAP-TTLS with mutual cert validation).",
                        cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
                        cwe="CWE-327",
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                        evidence_level=EvidenceLevel.E2,
                    )
                )

        # 2. NAS Client Inventory & Non-Disclosing Shared-Secret Policy Check
        seen_secret_hashes: dict[str, list[str]] = {}
        for cli in clients:
            c_name = str(cli.get("name") or cli.get("ip_cidr") or "NAS-Client")
            ip_cidr = str(cli.get("ip_cidr", ""))
            if ip_cidr in ("0.0.0.0/0", "::/0") or ip_cidr.endswith(("/8", "/16")):
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M27-WILDCARD-NAS-CLIENT",
                        title=f"Overly Broad RADIUS NAS Client Definition ('{ip_cidr}')",
                        affected_asset=f"NAS Client: {c_name}",
                        ip_address=ip_cidr,
                        affected_component="RADIUS NAS Client ACL",
                        evidence=f"RADIUS client '{c_name}' configured with broad network CIDR '{ip_cidr}'.",
                        description="Wildcard or oversized NAS IP ranges permit unauthorized devices to probe or spoof RADIUS requests.",
                        impact="Facilitates offline dictionary attacks against shared secrets and RADIUS spoofing.",
                        poc=f"Review RADIUS Network Access Client IP mask for '{c_name}'.",
                        remediation="Restrict RADIUS NAS entries to exact /32 management loopback IPs of authorized APs/WLCs.",
                        cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N",
                        cwe="CWE-284",
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                        evidence_level=EvidenceLevel.E2,
                    )
                )

            secret_len = int(cli.get("shared_secret_length", 0) or (len(str(cli.get("shared_secret", ""))) if cli.get("shared_secret") else 0))
            secret_raw = str(cli.get("shared_secret", "") or "")
            weak_flag = bool(cli.get("weak_shared_secret")) or (secret_raw.lower() in _WEAK_SHARED_SECRET_HINTS if secret_raw else False)
            if (secret_len > 0 and secret_len < 20) or weak_flag:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M27-WEAK-RADIUS-SHARED-SECRET",
                        title=f"Weak / Short RADIUS Shared-Secret Policy on NAS '{c_name}'",
                        affected_asset=f"NAS Client: {c_name}",
                        affected_component="RADIUS Shared Secret Policy",
                        evidence=(
                            f"NAS '{c_name}' shared-secret length={secret_len} chars (< 20 recommended) or matches weak-secret indicator. "
                            "[Secret value intentionally withheld & redacted]."
                        ),
                        description="Short or default RADIUS shared secrets can be brute-forced offline from captured RADIUS packets.",
                        impact="Allows spoofing of RADIUS responses and attribute tampering.",
                        poc=f"Verify shared-secret policy compliance for '{c_name}' without disclosing secret values.",
                        remediation="Generate unique 32+ character high-entropy per-NAS RADIUS shared secrets and migrate to RadSec TLS.",
                        cvss_vector="CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
                        cwe="CWE-521",
                        category=FindingCategory.SECURITY_MISCONFIGURATION,
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                        evidence_level=EvidenceLevel.E2,
                    )
                )
            if cli.get("secret_fingerprint"):
                seen_secret_hashes.setdefault(str(cli["secret_fingerprint"]), []).append(c_name)

        for _fp, nas_names in seen_secret_hashes.items():
            if len(nas_names) > 1:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M27-SHARED-SECRET-REUSE",
                        title=f"RADIUS Shared Secret Reused Across Multiple NAS Devices ({len(nas_names)} clients)",
                        affected_asset=", ".join(nas_names[:4]),
                        affected_component="Per-NAS Secret Isolation",
                        evidence=f"Identical shared-secret fingerprint shared across {len(nas_names)} NAS clients.",
                        description="Compromise of a single AP/controller exposes RADIUS trust for all NAS devices sharing that secret.",
                        impact="Lateral compromise of authentication trust across sites.",
                        poc="Compare cryptographic fingerprints of per-NAS secrets.",
                        remediation="Assign unique high-entropy shared secrets per NAS / WLC or enforce mutual mTLS via RadSec.",
                        severity_override=Severity.MEDIUM,
                        category=FindingCategory.OPERATIONAL_WEAKNESS,
                        cwe="CWE-798",
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                        evidence_level=EvidenceLevel.E2,
                    )
                )

        # 3. EAP-TLS PKI Certificate Chain, Expiry, Identity & Revocation Checks
        for cert in certs:
            subj = str(cert.get("subject_cn") or cert.get("san") or "RADIUS-EAP-Cert")
            issues: list[str] = []
            if cert.get("chain_complete") is False:
                issues.append("incomplete CA certificate chain")
            if cert.get("san_matches_hostname") is False:
                issues.append("SAN/hostname mismatch")
            if cert.get("revocation_check_enabled") is False:
                issues.append("CRL/OCSP revocation checking disabled")
            days_left = cert.get("days_to_expiry")
            if days_left is not None and int(days_left) <= 30:
                issues.append(f"expires in {days_left} day(s)" if int(days_left) >= 0 else "EXPIRED")
            if issues:
                is_expired = days_left is not None and int(days_left) < 0
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M27-EAP-CERT-VALIDATION",
                        title=f"RADIUS / EAP-TLS Server Certificate Issue on '{subj}'",
                        affected_asset=f"EAP Certificate: {subj}",
                        affected_component="802.1X EAP-TLS PKI Trust",
                        evidence=f"Certificate '{subj}' flags: {', '.join(issues)}.",
                        description="Flaws in RADIUS server PKI validation break mutual trust or cause imminent authentication outages.",
                        impact="Supplicants may accept rogue servers or fail 802.1X authentication globally.",
                        poc=f"Inspect EAP server certificate SAN, chain, validity window, and OCSP/CRL policy for '{subj}'.",
                        remediation="Deploy valid CA-signed server certs with strict SAN matching, OCSP stapling/CRL checks, and automated renewal.",
                        severity_override=Severity.HIGH if (is_expired or "SAN" in " ".join(issues)) else Severity.MEDIUM,
                        cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:L",
                        cwe="CWE-295",
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                        evidence_level=EvidenceLevel.E2,
                    )
                )

        # 4. Failure Lockout Policy
        if aaa_pol and (aaa_pol.get("fail_lockout_threshold") in (None, 0, False)):
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M27-AAA-NO-LOCKOUT",
                    title="RADIUS Authentication Policy Lacks Failure Rate-Limiting / Lockout Guard",
                    affected_asset="AAA Lockout Policy",
                    affected_component="Brute-Force Protection Policy",
                    evidence=f"aaa_policy.fail_lockout_threshold={aaa_pol.get('fail_lockout_threshold')}.",
                    description="Missing authentication lockout/rate-limiting allows continuous credential spraying over PEAP/TTLS.",
                    impact="Elevated password spraying risk against enterprise 802.1X accounts.",
                    poc="Review RADIUS failure threshold and tarpit settings.",
                    remediation="Enforce smart authentication throttling/lockout and alert on repeated 802.1X failures.",
                    severity_override=Severity.LOW,
                    category=FindingCategory.SECURITY_MISCONFIGURATION,
                    cwe="CWE-307",
                    detection_method=DetectionMethod.CONFIG_INSPECTION,
                    evidence_level=EvidenceLevel.E2,
                )
            )

        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="radius_infrastructure_audit",
            title="M27 Advanced RADIUS & AAA Infrastructure Assessment",
            content={
                "servers_audited": len(servers),
                "clients_audited": len(clients),
                "certs_audited": len(certs),
                "findings": len(findings),
            },
            detection_method=DetectionMethod.CONFIG_INSPECTION,
            filename_hint="m27_radius_auth.json",
        )
        result = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status=ModuleExecutionStatus.NOT_APPLICABLE if assets_count == 0 else ModuleExecutionStatus.COMPLETED,
            assets_discovered=assets_count,
            assets_in_scope=assets_count,
            assets_eligible=assets_count,
            assets_tested=assets_count,
            assets_assessed_ok=assets_count,
            coverage_pct=100.0 if assets_count > 0 else 0.0,
            detection_tiers_used=[DetectionMethod.CONFIG_INSPECTION],
            findings=findings,
            evidence_items=[ev],
            summary=f"Audited {len(servers)} RADIUS server(s), {len(clients)} NAS client(s), and {len(certs)} cert(s); raised {len(findings)} finding(s).",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(result)
        self.log_audit(engagement.engagement_id, "radius_assess", details=result.summary)
        return result
