from __future__ import annotations

"""
TIRad v1.0.0 Compliance Control Mapper (ISO 27001:2022, CERT-In 2022, India DPDP 2023).

Pure stdlib reference mapping accompanying MITRE ATT&CK. Note: organizational
obligations such as CERT-In 6-hour incident reporting are tagged strictly as
`informational_support`, never Pass/Fail.
"""

from typing import Dict, List

from tirad.core.schema import Finding


def _ref(framework: str, control_id: str, title: str, relation: str = "supports") -> Dict[str, str]:
    return {
        "framework": framework,
        "control_id": control_id,
        "control_title": title,
        "relation": relation,
    }


MODULE_COMPLIANCE_MAP: Dict[str, List[Dict[str, str]]] = {
    "TIRAD-ACL": [
        _ref("ISO 27001:2022", "A.5.15", "Access Control", "direct"),
        _ref("ISO 27001:2022", "A.8.2", "Privileged Access Rights", "direct"),
        _ref("DPDP Act 2023", "Sec 8(5)", "Reasonable Security Safeguards (Access Control)"),
        _ref("CERT-In 2022", "Dir-iv", "Maintain Logs & Privileged Access Audit Trail", "informational_support"),
    ],
    "TIRAD-ADCS": [
        _ref("ISO 27001:2022", "A.8.24", "Use of Cryptography", "direct"),
        _ref("ISO 27001:2022", "A.8.2", "Privileged Access Rights", "direct"),
        _ref("DPDP Act 2023", "Sec 8(5)", "Reasonable Security Safeguards (PKI/Auth)"),
    ],
    "TIRAD-LDAP": [
        _ref("ISO 27001:2022", "A.8.20", "Network Security", "direct"),
        _ref("ISO 27001:2022", "A.8.24", "Use of Cryptography", "direct"),
        _ref("DPDP Act 2023", "Sec 8(5)", "Data-in-Transit Protection"),
    ],
    "TIRAD-KRB": [
        _ref("ISO 27001:2022", "A.5.17", "Authentication Information", "direct"),
        _ref("ISO 27001:2022", "A.8.24", "Use of Cryptography", "direct"),
        _ref("DPDP Act 2023", "Sec 8(5)", "Strong Authentication Safeguards"),
    ],
    "TIRAD-POSTURE": [
        _ref("ISO 27001:2022", "A.5.16", "Identity Management", "direct"),
        _ref("ISO 27001:2022", "A.5.17", "Authentication Information", "direct"),
        _ref("ISO 27001:2022", "A.8.9", "Configuration Management", "supports"),
        _ref("CERT-In 2022", "Dir-iii", "Time Sync & Security Baseline Readiness", "informational_support"),
    ],
    "TIRAD-GPO": [
        _ref("ISO 27001:2022", "A.8.9", "Configuration Management", "direct"),
        _ref("ISO 27001:2022", "A.5.17", "Authentication Information", "direct"),
        _ref("DPDP Act 2023", "Sec 8(5)", "Credential Protection Safeguards"),
    ],
    "TIRAD-TRUST": [
        _ref("ISO 27001:2022", "A.5.15", "Access Control", "direct"),
        _ref("ISO 27001:2022", "A.8.22", "Segregation of Networks", "supports"),
    ],
    "TIRAD-ENTRA": [
        _ref("ISO 27001:2022", "A.5.16", "Identity Management", "direct"),
        _ref("ISO 27001:2022", "A.8.5", "Secure Authentication", "direct"),
        _ref("DPDP Act 2023", "Sec 8(5)", "Hybrid Identity Safeguards"),
    ],
    "TIRAD-LIFE": [
        _ref("ISO 27001:2022", "A.5.18", "Access Rights (Provisioning/Deprovisioning)", "direct"),
        _ref("ISO 27001:2022", "A.6.5", "Responsibilities After Termination", "supports"),
        _ref("DPDP Act 2023", "Sec 8(5)", "Least-Privilege Lifecycle Controls"),
    ],
    "TIRNET-SMB": [
        _ref("ISO 27001:2022", "A.8.20", "Network Security", "direct"),
        _ref("ISO 27001:2022", "A.8.24", "Use of Cryptography", "direct"),
        _ref("DPDP Act 2023", "Sec 8(5)", "File-Share Confidentiality & Integrity"),
    ],
    "TIRNET-TLS": [
        _ref("ISO 27001:2022", "A.8.24", "Use of Cryptography", "direct"),
        _ref("DPDP Act 2023", "Sec 8(5)", "Encryption in Transit"),
    ],
    "TIRNET-NTLM": [
        _ref("ISO 27001:2022", "A.8.5", "Secure Authentication", "direct"),
        _ref("ISO 27001:2022", "A.8.20", "Network Security", "direct"),
    ],
    "TIRNET-SVC": [
        _ref("ISO 27001:2022", "A.8.9", "Configuration Management", "direct"),
        _ref("ISO 27001:2022", "A.8.20", "Network Security", "supports"),
    ],
    "TIRNET-SEG": [
        _ref("ISO 27001:2022", "A.8.22", "Segregation of Networks", "direct"),
        _ref("DPDP Act 2023", "Sec 8(5)", "Critical Zone Isolation"),
    ],
    "TIRNET-DNS": [
        _ref("ISO 27001:2022", "A.8.20", "Network Security", "direct"),
        _ref("ISO 27001:2022", "A.8.9", "Configuration Management", "direct"),
        _ref("CERT-In 2022", "Dir-ii", "DNS/Network Logging & Hygiene", "informational_support"),
    ],
    "TIRNET-SNMP": [
        _ref("ISO 27001:2022", "A.8.9", "Configuration Management", "direct"),
        _ref("ISO 27001:2022", "A.8.24", "Use of Cryptography", "direct"),
    ],
    "TIRAD-LAPS": [
        _ref("ISO 27001:2022", "A.5.17", "Authentication Information", "direct"),
        _ref("ISO 27001:2022", "A.8.2", "Privileged Access Rights", "direct"),
        _ref("DPDP Act 2023", "Sec 8(5)", "Local Admin Credential Protection"),
    ],
    "TIRAD-DRIFT": [
        _ref("ISO 27001:2022", "A.5.18", "Access Rights Review", "direct"),
        _ref("CERT-In 2022", "Dir-iv", "Privileged Access Change Audit Trail", "informational_support"),
    ],
    "TIRAD-AUTH": [
        _ref("ISO 27001:2022", "A.8.5", "Secure Authentication", "direct"),
        _ref("ISO 27001:2022", "A.8.24", "Use of Cryptography", "supports"),
    ],
    "TIRAD-CORR": [
        _ref("ISO 27001:2022", "A.5.15", "Access Control", "supports"),
        _ref("ISO 27001:2022", "A.8.2", "Privileged Access Rights", "supports"),
    ],
    "TIRNET-EP": [
        _ref("ISO 27001:2022", "A.8.7", "Protection Against Malware", "direct"),
        _ref("ISO 27001:2022", "A.8.8", "Management of Technical Vulnerabilities", "direct"),
        _ref("ISO 27001:2022", "A.8.9", "Configuration Management", "direct"),
    ],
    "TIRNET-PROTO": [
        _ref("ISO 27001:2022", "A.8.20", "Network Security", "direct"),
        _ref("ISO 27001:2022", "A.8.24", "Use of Cryptography", "supports"),
    ],
    "TIRNET-IPV6": [
        _ref("ISO 27001:2022", "A.8.20", "Network Security", "direct"),
        _ref("ISO 27001:2022", "A.8.22", "Segregation of Networks", "supports"),
    ],
}


def enrich_findings_with_compliance(findings: List[Finding]) -> List[Finding]:
    """Attach ISO 27001:2022, CERT-In 2022, and DPDP Act 2023 control references."""
    for f in findings:
        if not f.compliance:
            refs = MODULE_COMPLIANCE_MAP.get(str(f.module or "").upper())
            if refs:
                f.compliance = [dict(r) for r in refs]
    return findings
