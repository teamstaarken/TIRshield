from __future__ import annotations

import re
from collections import defaultdict
from typing import Any, Dict, Iterable, List

CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)

CWE_COMPLIANCE_MAP: Dict[str, Dict[str, List[str]]] = {
    "CWE-89": {
        "owasp_asvs_v4_0_3": ["V5.3.4 - Parameterized Queries", "V5.3.5 - Injection Prevention"],
        "pci_dss_4": ["Req 6.2.4 - Prevent Injection Attacks (related control)"],
        "iso_27001_2022": ["A.8.28 - Secure Coding"],
        "dpdp_india": ["DPDP Act, 2023 Sec 8(5) & DPDP Rules, 2025 Rule 6 - Reasonable Security Safeguards (related)"],
        "rbi_dpsc": ["Para 11 - Application Security Controls & Input Validation (verify against applicable circular)"],
    },
    "CWE-78": {
        "owasp_asvs_v4_0_3": ["V5.3.8 - OS Command Injection Defense"],
        "pci_dss_4": ["Req 6.2.4 - Prevent Injection Attacks (related control)"],
        "iso_27001_2022": ["A.8.28 - Secure Coding"],
        "dpdp_india": ["DPDP Act, 2023 Sec 8(5) - Prevent Unauthorized Access to Personal Data (related)"],
        "rbi_dpsc": ["Para 11 - Secure Coding & Server Hardening (verify against applicable circular)"],
    },
    "CWE-79": {
        "owasp_asvs_v4_0_3": ["V5.3.3 - Context-Aware Output Encoding"],
        "pci_dss_4": ["Req 6.2.4 - Prevent Cross-Site Scripting (XSS) (related control)"],
        "iso_27001_2022": ["A.8.28 - Secure Coding"],
        "dpdp_india": ["DPDP Act, 2023 Sec 8(5) - Protect Session & Personal Data (related)"],
        "rbi_dpsc": ["Para 12 - Web Application Security Controls (verify against applicable circular)"],
    },
    "CWE-95": {
        "owasp_asvs_v4_0_3": ["V5.2.4 - Avoid Dynamic Code Evaluation"],
        "pci_dss_4": ["Req 6.2.4 - Prevent Code Injection (related control)"],
        "iso_27001_2022": ["A.8.28 - Secure Coding"],
        "dpdp_india": ["DPDP Act, 2023 Sec 8(5) - Reasonable Security Safeguards (related)"],
        "rbi_dpsc": ["Para 11 - Secure Application Coding (verify against applicable circular)"],
    },
    "CWE-502": {
        "owasp_asvs_v4_0_3": ["V5.5.3 - Safe Deserialization"],
        "pci_dss_4": ["Req 6.2.4 - Prevent Insecure Deserialization (related control)"],
        "iso_27001_2022": ["A.8.28 - Secure Coding", "A.8.25 - Secure SDLC"],
        "dpdp_india": ["DPDP Act, 2023 Sec 8(5) - Reasonable Security Safeguards (related)"],
        "rbi_dpsc": ["Para 11 - Secure API & Serialization Handling (verify against applicable circular)"],
    },
    "CWE-798": {
        "owasp_asvs_v4_0_3": ["V2.10.4 - No Hardcoded Passwords/Secrets", "V6.4.1 - Secrets Management"],
        "pci_dss_4": ["Req 8.6.2 - Manage System/Application Account Credentials (related control)", "Req 8.3.2 - Strong Authentication"],
        "iso_27001_2022": ["A.5.17 - Authentication Information", "A.8.24 - Cryptography"],
        "dpdp_india": ["DPDP Rules, 2025 Rule 6(1)(b) - Access Control & Credential Protection (related)"],
        "rbi_dpsc": ["Para 10 - Credential & Key Protection (verify against applicable circular)"],
    },
    "CWE-321": {
        "owasp_asvs_v4_0_3": ["V6.4.1 - Secret/Key Management"],
        "pci_dss_4": ["Req 3.6.1 - Cryptographic Key Management (related control)"],
        "iso_27001_2022": ["A.8.24 - Use of Cryptography"],
        "dpdp_india": ["DPDP Rules, 2025 Rule 6(1)(a) - Encryption & Key Safeguards (related)"],
        "rbi_dpsc": ["Para 10 - Cryptographic Key Management (verify against applicable circular)"],
    },
    "CWE-328": {
        "owasp_asvs_v4_0_3": ["V6.2.2 - Industry-Approved Cryptographic Algorithms"],
        "pci_dss_4": ["Req 3.5.1 - Strong Cryptography for Stored Data (related control)"],
        "iso_27001_2022": ["A.8.24 - Use of Cryptography"],
        "dpdp_india": ["DPDP Rules, 2025 Rule 6(1)(a) - Appropriate Encryption / Obfuscation (related)"],
        "rbi_dpsc": ["Para 10 - Approved Cryptographic Standards (verify against applicable circular)"],
    },
    "CWE-295": {
        "owasp_asvs_v4_0_3": ["V9.2.1 - TLS Certificate Validation"],
        "pci_dss_4": ["Req 4.2.1 - Strong Cryptography & Valid Certificates in Transit (related control)"],
        "iso_27001_2022": ["A.8.20 - Network Security", "A.8.24 - Cryptography"],
        "dpdp_india": ["DPDP Rules, 2025 Rule 6(1)(a) - Protection of Personal Data in Transit (related)"],
        "rbi_dpsc": ["Para 13 - Secure Communication Channels (TLS) (verify against applicable circular)"],
    },
    "CWE-319": {
        "owasp_asvs_v4_0_3": ["V9.1.1 - Encrypted Data Transmission"],
        "pci_dss_4": ["Req 4.2.1 - Encrypt Transmission over Open Networks (related control)"],
        "iso_27001_2022": ["A.8.24 - Use of Cryptography"],
        "dpdp_india": ["DPDP Rules, 2025 Rule 6(1)(a) - Encryption of Personal Data in Transit (related)"],
        "rbi_dpsc": ["Para 13 - End-to-End Encryption for Payment Apps (verify against applicable circular)"],
    },
    "CWE-489": {
        "owasp_asvs_v4_0_3": ["V14.3.3 - Disable Debug Modes in Production"],
        "pci_dss_4": ["Req 6.5.4 - Remove Debug & Test Code before Production (related control)"],
        "iso_27001_2022": ["A.8.9 - Configuration Management", "A.8.31 - Separation of Environments"],
        "dpdp_india": ["DPDP Act, 2023 Sec 8(5) - Prevent Accidental Disclosure (related)"],
        "rbi_dpsc": ["Para 14 - Hardened Release Builds (verify against applicable circular)"],
    },
    "CWE-530": {
        "owasp_asvs_v4_0_3": ["V8.2.1 - Sensitive Client-Side Data Protection"],
        "pci_dss_4": ["Req 3.3.1 - Do Not Retain Unprotected Sensitive Data (related control)"],
        "iso_27001_2022": ["A.8.12 - Data Leakage Prevention"],
        "dpdp_india": ["DPDP Rules, 2025 Rule 6(1)(a) - Prevent Unauthorized Personal Data Extraction (related)"],
        "rbi_dpsc": ["Para 14 - Local Storage Hardening (verify against applicable circular)"],
    },
    "CWE-926": {
        "owasp_asvs_v4_0_3": ["V4.1.1 - Enforce Access Control on Exposed Interfaces"],
        "owasp_masvs_v2_0": ["MASVS-PLATFORM-1 - Restrict Exported Android IPC Components"],
        "pci_dss_4": ["Req 6.2.4 - Prevent Broken Access Control (related control)"],
        "iso_27001_2022": ["A.8.3 - Information Access Restriction"],
        "dpdp_india": ["DPDP Rules, 2025 Rule 6(1)(b) - Access Control Safeguards (related)"],
        "rbi_dpsc": ["Para 14 - Mobile IPC & Permission Hardening (verify against applicable circular)"],
    },
    "CWE-611": {
        "owasp_asvs_v4_0_3": ["V5.5.2 - Disable XML External Entities (XXE)"],
        "pci_dss_4": ["Req 6.2.4 - Prevent Injection & Parser Attacks (related control)"],
        "iso_27001_2022": ["A.8.28 - Secure Coding"],
        "dpdp_india": ["DPDP Act, 2023 Sec 8(5) - Reasonable Security Safeguards (related)"],
        "rbi_dpsc": ["Para 11 - Secure XML/API Processing (verify against applicable circular)"],
    },
    "CWE-942": {
        "owasp_asvs_v4_0_3": ["V14.5.3 - Strict CORS Origin Policy"],
        "pci_dss_4": ["Req 6.4.1 - Web Application Configuration Security (related control)"],
        "iso_27001_2022": ["A.8.9 - Configuration Management"],
        "dpdp_india": ["DPDP Act, 2023 Sec 8(5) - Prevent Cross-Origin Data Leakage (related)"],
        "rbi_dpsc": ["Para 12 - Web & API Access Controls (verify against applicable circular)"],
    },
    "CWE-1395": {
        "owasp_asvs_v4_0_3": ["V14.2.1 - Maintain Updated Third-Party Components"],
        "pci_dss_4": ["Req 6.3.2 - Maintain Software Inventory & Patch Vulnerabilities (related control)"],
        "iso_27001_2022": ["A.8.8 - Management of Technical Vulnerabilities"],
        "dpdp_india": ["DPDP Rules, 2025 Rule 6(1)(e) - Vulnerability Remediation Safeguards (related)"],
        "rbi_dpsc": ["Para 15 - Third-Party Component & Patch Management (verify against applicable circular)"],
    },
    "CWE-16": {
        "owasp_asvs_v4_0_3": ["V14.1.1 - Hardened Build & Infrastructure Configuration"],
        "pci_dss_4": ["Req 2.2.1 - System Configuration Standards (related control)"],
        "iso_27001_2022": ["A.8.9 - Configuration Management"],
        "dpdp_india": ["DPDP Act, 2023 Sec 8(5) - Infrastructure Security Safeguards (related)"],
        "rbi_dpsc": ["Para 9 - Secure Infrastructure Configuration (verify against applicable circular)"],
    },
    "CWE-918": {
        "owasp_asvs_v4_0_3": ["V12.6.1 - SSRF Allowlist Protection"],
        "pci_dss_4": ["Req 6.2.4 - Prevent Server-Side Request Forgery (related control)"],
        "iso_27001_2022": ["A.8.20 - Network Security", "A.8.28 - Secure Coding"],
        "dpdp_india": ["DPDP Act, 2023 Sec 8(5) - Protect Internal Data Stores (related)"],
        "rbi_dpsc": ["Para 11 - Network & Outbound Request Filtering (verify against applicable circular)"],
    },
    "CWE-287": {
        "owasp_asvs_v4_0_3": ["V2.1.1 - Strong Authentication Verification"],
        "pci_dss_4": ["Req 8.3.1 - Verify Authentication Controls (related control)"],
        "iso_27001_2022": ["A.8.5 - Secure Authentication"],
        "dpdp_india": ["DPDP Rules, 2025 Rule 6(1)(b) - Access Control Safeguards (related)"],
        "rbi_dpsc": ["Para 10 - Authentication Controls (verify against applicable circular)"],
    },
}

DEFAULT_COMPLIANCE: Dict[str, List[str]] = {
    "owasp_asvs_v4_0_3": ["V1.1.1 - Secure Software Development Lifecycle (general baseline)"],
    "pci_dss_4": ["Req 6.2.4 - Secure Coding Practices (related control)"],
    "iso_27001_2022": ["A.8.28 - Secure Coding"],
    "dpdp_india": ["DPDP Act, 2023 Sec 8(5) - Reasonable Security Safeguards (related)"],
    "rbi_dpsc": ["Para 11 - Application Security Controls (verify against applicable circular)"],
}


def map_cwe_to_compliance(cwe_field: str) -> Dict[str, List[str]]:
    codes = [m.group(0).upper() for m in CWE_RE.finditer(cwe_field or "")]
    merged: Dict[str, set[str]] = defaultdict(set)

    for code in codes:
        mapping = CWE_COMPLIANCE_MAP.get(code)
        if mapping:
            for std, controls in mapping.items():
                merged[std].update(controls)

    if not merged:
        return {k: list(v) for k, v in DEFAULT_COMPLIANCE.items()}

    return {std: sorted(ctrls) for std, ctrls in merged.items()}


def summarize_compliance(findings: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """Aggregate impacted regulatory controls across all non-false-positive findings."""
    framework_controls: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
    total_mapped = 0

    for f in findings:
        if f.get("validation_status") == "False Positive":
            continue
        comp = f.get("compliance") or map_cwe_to_compliance(str(f.get("cwe", "")))
        total_mapped += 1
        for std, ctrls in comp.items():
            for ctrl in ctrls:
                framework_controls[std][ctrl] += 1

    return {
        "mapped_findings_count": total_mapped,
        "frameworks": {
            std: [
                {"control": ctrl, "finding_count": cnt}
                for ctrl, cnt in sorted(ctrls.items(), key=lambda kv: (-kv[1], kv[0]))
            ]
            for std, ctrls in sorted(framework_controls.items())
        },
    }