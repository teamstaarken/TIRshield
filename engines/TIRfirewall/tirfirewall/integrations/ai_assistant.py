"""Optional pluggable AI-assisted explanation layer (SOW 12.5).

Mandatory safeguards:
- Deterministic rule engines remain the sole source of truth.
- AI cannot declare compliance, calculate CVSS/EPSS, or execute firewall changes.
- All configuration text is redacted and wrapped against prompt injection before transmission.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from tirfirewall.core.finding import Finding
from tirfirewall.security.redaction import redact_secrets
from tirfirewall.security.sanitize import wrap_untrusted_for_ai


class AIProvider(ABC):
    @abstractmethod
    def complete(self, prompt: str) -> str:
        ...


class DeterministicOfflineExplainer:
    """Zero-network fallback explainer producing traceable analyst-friendly summaries."""

    def explain_finding(self, finding: Finding) -> str:
        red_ev = redact_secrets(finding.technical_evidence).redacted_text
        wrapped = wrap_untrusted_for_ai(finding.check_id, red_ev)
        return (
            f"[TIRfirewall Offline Explanation — Non-Authoritative Aid]\n"
            f"Finding: {finding.finding_id} ({finding.check_id}) — {finding.title}\n"
            f"Severity: {finding.severity.value}\n"
            f"Why it matters: {finding.security_impact}\n"
            f"Business context: {finding.business_impact}\n"
            f"Recommended action (manual change control required): {finding.recommendation}\n"
            f"Evidence snapshot (redacted):\n{wrapped}\n"
            f"Note: Deterministic engine findings remain authoritative; verify manually before closure."
        )


def explain_with_optional_ai(finding: Finding, provider: AIProvider | None = None) -> str:
    """Use optional pluggable AI provider with redaction + prompt-injection guards, else offline explainer."""
    if provider is None:
        return DeterministicOfflineExplainer().explain_finding(finding)
    red_ev = redact_secrets(finding.technical_evidence).redacted_text
    prompt = (
        "You are assisting a security auditor. Never claim compliance, never calculate CVSS/EPSS/CVE "
        "applicability, and never output commands that directly mutate production firewalls.\n"
        f"Explain finding {finding.check_id} ({finding.title}) in clear business and technical language.\n"
        + wrap_untrusted_for_ai(finding.check_id, red_ev)
    )
    return (
        "[AI-Assisted Explanation — MUST Be Verified by Analyst Against Evidence]\n"
        + provider.complete(prompt)
    )
