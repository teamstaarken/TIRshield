from __future__ import annotations

"""
TIRad v1.0.0 Dedicated Active Directory Trusts Module (M12 — Read-Only).

Deeply evaluates trust relationships (including SharpHound v4/v5 imported trusts):
  - SID Filtering / Quarantine disabled (`TIRAD-TRUST-001`)
  - Selective Authentication disabled on inbound/bidirectional trust (`TIRAD-TRUST-002`)
  - Weak trust encryption (RC4-only / AES disabled) or cross-forest TGT delegation (`TIRAD-TRUST-003`)
  - Emits `external_trust` edges feeding TIRAD-M19.
"""

from typing import Any, Dict, List, Tuple

from tirad.core.schema import Confidence, EvidenceState, Finding, FindingStatus, Severity


def audit_ad_trusts(ad_data: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], List[Finding]]:
    findings: List[Finding] = []
    edges: List[Dict[str, Any]] = []
    domain = str(ad_data.get("domain") or "unknown.domain")
    trusts = [t for t in (ad_data.get("trusts") or []) if isinstance(t, dict)]
    if not trusts:
        return edges, findings

    no_sid_filter: List[Dict[str, Any]] = []
    no_sel_auth: List[Dict[str, Any]] = []
    crypto_or_tgt: List[Dict[str, Any]] = []

    for tr in trusts:
        partner = str(tr.get("partner") or tr.get("target_domain") or "partner.domain")
        direction = str(tr.get("direction") or "unknown").lower()
        t_type = str(tr.get("trust_type") or "external").lower()
        sid_filter = tr.get("sid_filtering_enabled")
        sel_auth = tr.get("selective_auth")
        tgt_deleg = tr.get("tgt_delegation_enabled")
        enc_types = str(tr.get("encryption_types") or "").lower()

        if sid_filter is False:
            no_sid_filter.append({"partner": partner, "direction": direction, "trust_type": t_type})
            edges.append({
                "source": f"Trusted Domain:{partner}",
                "relation": "Trust:NoSIDFiltering",
                "target": "Tier-0: Domain Admins",
                "evidence_state": "inferred",
                "evidence_ref": "TIRAD-TRUST-001",
            })

        if direction in ("inbound", "bidirectional") and sel_auth is False:
            no_sel_auth.append({"partner": partner, "direction": direction, "trust_type": t_type})
            edges.append({
                "source": f"Trusted Domain:{partner}",
                "relation": "Trust:NoSelectiveAuth",
                "target": f"Zone:tier0",
                "evidence_state": "inferred",
                "evidence_ref": "TIRAD-TRUST-002",
            })

        issues: List[str] = []
        if tgt_deleg is True:
            issues.append("Cross-trust TGT delegation enabled")
        if enc_types and "rc4" in enc_types and "aes" not in enc_types:
            issues.append(f"Weak trust encryption ({enc_types})")
        if tr.get("aes_enabled") is False:
            issues.append("AES disabled on trust object")
        if issues:
            crypto_or_tgt.append({"partner": partner, "issues": issues})

    if no_sid_filter:
        findings.append(Finding(
            finding_id="TIRAD-TRUST-001",
            module="TIRAD-TRUST",
            title="AD Domain Trust Has SID Filtering (Quarantine) Disabled",
            asset=domain,
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            status=FindingStatus.FAIL,
            evidence_state=EvidenceState.OBSERVED,
            zone="external_trust",
            summary=f"{len(no_sid_filter)} trust(s) in '{domain}' disable SID filtering, permitting cross-domain SIDHistory privilege risks.",
            evidence={"domain": domain, "trusts": no_sid_filter, "detection_method": "ad_trust_attribute_audit", "cvss": 9.0, "cwe": "CWE-269"},
            remediation="Enable SID Filtering (Quarantine) via netdom trust /quarantine:yes and validate trust necessity.",
        ))

    if no_sel_auth:
        findings.append(Finding(
            finding_id="TIRAD-TRUST-002",
            module="TIRAD-TRUST",
            title="AD Domain Trust Lacks Selective Authentication",
            asset=domain,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            status=FindingStatus.FAIL,
            evidence_state=EvidenceState.OBSERVED,
            zone="external_trust",
            summary=f"{len(no_sel_auth)} inbound/bidirectional trust(s) allow domain-wide authentication instead of Selective Authentication.",
            evidence={"domain": domain, "trusts": no_sel_auth, "detection_method": "ad_trust_attribute_audit", "cvss": 7.8, "cwe": "CWE-284"},
            remediation="Enable Selective Authentication on external/forest trusts and grant 'Allowed to Authenticate' only on required resources.",
        ))

    if crypto_or_tgt:
        findings.append(Finding(
            finding_id="TIRAD-TRUST-003",
            module="TIRAD-TRUST",
            title="AD Trust Weak Encryption or Cross-Trust TGT Delegation Enabled",
            asset=domain,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            status=FindingStatus.FAIL,
            evidence_state=EvidenceState.OBSERVED,
            zone="external_trust",
            summary=f"{len(crypto_or_tgt)} trust(s) permit RC4-only crypto or cross-trust TGT delegation.",
            evidence={"domain": domain, "trusts": crypto_or_tgt, "detection_method": "ad_trust_attribute_audit", "cvss": 7.6, "cwe": "CWE-327"},
            remediation="Enable AES128/AES256 on trust objects and disable EnableTGTDelegation unless explicitly justified.",
        ))

    if not (no_sid_filter or no_sel_auth or crypto_or_tgt):
        findings.append(Finding(
            finding_id="TIRAD-TRUST-001",
            module="TIRAD-TRUST",
            title="AD Domain Trusts Meet Security Baseline",
            asset=domain,
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            status=FindingStatus.VERIFIED_PASS,
            evidence_state=EvidenceState.OBSERVED,
            zone="external_trust",
            summary=f"Audited {len(trusts)} trust relationship(s); SID filtering, selective auth, and crypto meet baseline.",
            evidence={"domain": domain, "trusts_audited": len(trusts)},
        ))

    return edges, findings
