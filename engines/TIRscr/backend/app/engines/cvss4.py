"""Deterministic CVSS v4.0 base-vector and rationale estimator for TIRscr findings.

Scores are derived transparently from CWE impact profile, attack vector, privileges
required, user interaction, and observed defensive controls — never raw keywords alone.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Tuple

from app.schemas.finding import Severity, ValidationStatus


@dataclass(frozen=True)
class Cvss4Estimate:
    vector: str
    score: float
    rationale: str


# (AV, AC, AT, PR, UI, VC, VI, VA, base_score, impact_note)
_CWE_PROFILES: dict[str, Tuple[str, str, str, str, str, str, str, str, float, str]] = {
    "CWE-89": ("N", "L", "N", "N", "N", "H", "H", "H", 9.3, "Unauthenticated SQL syntax manipulation risks full confidentiality, integrity, and availability compromise."),
    "CWE-95": ("N", "L", "N", "N", "N", "H", "H", "H", 9.3, "Dynamic code execution enables arbitrary code execution under the application identity."),
    "CWE-502": ("N", "L", "N", "N", "N", "H", "H", "H", 9.3, "Unsafe deserialization permits arbitrary object gadget execution and host compromise."),
    "CWE-347": ("N", "L", "N", "N", "N", "H", "H", "N", 9.3, "Unverified/unsigned JWT acceptance lets attackers forge identities and elevated privileges."),
    "CWE-78": ("N", "L", "N", "N", "N", "H", "H", "H", 9.3, "OS command injection can execute arbitrary commands on the host."),
    "CWE-1336": ("N", "L", "N", "N", "N", "H", "H", "H", 9.3, "Server-side template injection typically escalates to remote code execution."),
    "CWE-287": ("N", "L", "N", "N", "N", "H", "H", "N", 8.7, "Authentication bypass grants unauthorized access to protected accounts or functions."),
    "CWE-918": ("N", "L", "N", "N", "N", "H", "L", "L", 8.2, "SSRF exposes internal services, loopback endpoints, and cloud metadata APIs."),
    "CWE-611": ("N", "L", "N", "N", "N", "H", "L", "L", 8.2, "External entity/XSLT processing permits local file disclosure and internal SSRF."),
    "CWE-22": ("N", "L", "N", "N", "N", "H", "L", "N", 8.2, "Path traversal exposes or overwrites files outside the intended directory root."),
    "CWE-798": ("N", "L", "N", "N", "N", "H", "H", "N", 8.7, "Hardcoded credentials allow unauthorized login or API replay if leaked or shared."),
    "CWE-321": ("N", "L", "N", "N", "N", "H", "H", "N", 8.7, "Embedded cryptographic private key compromises all sessions or artifacts signed with it."),
    "CWE-943": ("N", "L", "N", "N", "N", "H", "H", "N", 8.7, "NoSQL operator injection can bypass authentication or extract arbitrary documents."),
    "CWE-915": ("N", "L", "N", "L", "N", "H", "H", "N", 8.5, "Mass assignment allows attackers to overwrite privileged fields such as role or balance."),
    "CWE-1321": ("N", "L", "N", "N", "N", "L", "H", "L", 8.3, "Prototype pollution modifies object inheritance and can alter authorization or control flow."),
    "CWE-79": ("N", "L", "N", "N", "A", "L", "L", "N", 5.3, "Unescaped HTML reflection lets attackers execute script in a victim browser (requires user interaction)."),
    "CWE-113": ("N", "L", "N", "N", "P", "L", "L", "N", 6.3, "Header/CRLF injection allows response splitting, cache poisoning, or injected headers."),
    "CWE-601": ("N", "L", "N", "N", "A", "L", "L", "N", 5.1, "Open redirect aids phishing and token theft when victims follow crafted links."),
    "CWE-614": ("N", "L", "P", "N", "P", "L", "L", "N", 5.3, "Cookies missing Secure/HttpOnly flags increase session hijacking exposure."),
    "CWE-916": ("N", "L", "P", "L", "N", "H", "N", "N", 7.1, "Weak password hashing accelerates offline credential cracking after database exposure."),
    "CWE-330": ("N", "L", "P", "N", "N", "H", "H", "N", 7.7, "Predictable PRNG enables token/OTP guessing and account takeover."),
    "CWE-120": ("N", "L", "P", "N", "N", "H", "H", "H", 8.7, "Unbounded memory copy risks heap/stack corruption, DoS, or code execution."),
    "CWE-190": ("N", "L", "P", "N", "N", "N", "H", "L", 6.9, "Integer overflow/narrowing cast corrupts price/size calculations or allocations."),
    "CWE-470": ("N", "L", "P", "L", "N", "H", "H", "H", 8.2, "Unsafe dynamic class loading may invoke unintended gadget classes."),
    "CWE-362": ("N", "H", "P", "L", "N", "N", "H", "L", 6.3, "Non-atomic check-then-act (TOCTOU) allows concurrent abuse such as double spending."),
    "CWE-250": ("L", "L", "N", "L", "N", "H", "H", "H", 6.9, "Excessive runtime privileges increase post-exploitation blast radius."),
    "CWE-328": ("N", "H", "P", "N", "N", "L", "L", "N", 5.9, "Weak hash algorithm degrades collision resistance in security-sensitive contexts."),
    "CWE-489": ("N", "L", "P", "N", "N", "L", "L", "N", 5.3, "Debug mode leaks internals and may expose interactive debugging interfaces."),
    "CWE-548": ("N", "L", "N", "N", "N", "L", "N", "N", 5.3, "Directory listing exposes internal filenames, backups, and deployment layout."),
    "CWE-525": ("N", "L", "P", "N", "P", "L", "N", "N", 5.3, "Shared proxy caching of dynamic routes risks leaking authenticated responses."),
    "CWE-732": ("L", "L", "N", "L", "N", "L", "H", "N", 5.3, "Over-permissive filesystem rights allow local tampering or disclosure."),
    "CWE-1104": ("N", "H", "P", "N", "N", "L", "L", "N", 3.7, "Unpinned floating dependencies expose builds to unexpected upstream changes."),
    "CWE-74": ("N", "L", "N", "N", "N", "H", "H", "N", 8.7, "Prompt injection overrides system instructions and may hijack downstream actions."),
    "CWE-269": ("N", "L", "N", "L", "N", "H", "H", "N", 8.5, "Improper privilege/agent scoping allows unauthorized tool execution."),
    "CWE-434": ("N", "L", "N", "L", "N", "H", "H", "H", 8.6, "Unrestricted file upload risks server-side code execution or file overwrite."),
    "CWE-532": ("L", "L", "N", "L", "N", "L", "N", "N", 5.3, "Sensitive data logged in plaintext exposes secrets to log readers."),
    "CWE-284": ("N", "L", "N", "N", "N", "H", "L", "N", 7.5, "Improper access-control rule lets callers bypass intended route restrictions."),
}


def estimate_cvss4(
    cwe: str,
    severity: Severity,
    validation_status: ValidationStatus,
    *,
    controls_present: bool = False,
) -> Cvss4Estimate:
    """Return a documented CVSS v4.0 base vector and rationale aligned with finding context."""
    primary = (cwe or "").split(",")[0].strip().upper()
    prof = _CWE_PROFILES.get(primary)
    if prof:
        av, ac, at, pr, ui, vc, vi, va, base_score, impact_note = prof
    else:
        av, ac, at, pr, ui, vc, vi, va, base_score, impact_note = (
            "N", "L", "P", "N", "N", "L", "L", "N", 5.3,
            "Static analysis pattern indicates a potential weakness requiring reachability review.",
        )

    score = base_score
    extra = ""
    if validation_status == ValidationStatus.REQUIRES_REVIEW or controls_present:
        # Reflect mitigating control or uncertain reachability honestly in attack requirements/score
        at = "P"
        ac = "H"
        if severity == Severity.LOW:
            score = min(score, 3.4)
            extra = " Downgraded due to compensating control or constrained input reachability."
        elif severity == Severity.MEDIUM:
            score = min(score, 5.5)
            extra = " Adjusted downward pending manual verification of surrounding controls."
    elif severity == Severity.CRITICAL:
        score = max(score, 9.0)
    elif severity == Severity.HIGH:
        score = max(7.0, min(score, 8.9))
    elif severity == Severity.MEDIUM:
        score = max(4.0, min(score, 6.9))
    elif severity == Severity.LOW:
        score = max(0.1, min(score, 3.9))
    else:
        score = 0.0

    vector = f"CVSS:4.0/AV:{av}/AC:{ac}/AT:{at}/PR:{pr}/UI:{ui}/VC:{vc}/VI:{vi}/VA:{va}/SC:N/SI:N/SA:N"
    rationale = f"{impact_note}{extra} Vector reflects AV:{av}, PR:{pr}, UI:{ui}, AT:{at}, CIA=({vc}/{vi}/{va})."
    return Cvss4Estimate(vector=vector, score=round(score, 1), rationale=rationale)
