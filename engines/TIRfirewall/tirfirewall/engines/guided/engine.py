"""Guided 10-step workflow helper & plain-language error translator (Module M35 / Sec 3.5)."""

from __future__ import annotations

GUIDED_STEPS: list[dict[str, str]] = [
    {"step": "1", "title": "Select client", "command": "tirfirewall engagement create --client \"<NAME>\" ..."},
    {"step": "2", "title": "Select engagement & scopes", "command": "tirfirewall engagement list"},
    {"step": "3", "title": "Import firewall configuration", "command": "tirfirewall assess \"<CONFIG>\" -e <ENG_ID>"},
    {"step": "4", "title": "Confirm detected vendor & platform", "command": "tirfirewall vendors"},
    {"step": "5", "title": "Review configuration readiness & parser coverage", "command": "tirfirewall readiness \"<CONFIG>\""},
    {"step": "6", "title": "Select baseline assessment profile", "command": "--baseline enterprise_perimeter|data_center|branch_office|..."},
    {"step": "7", "title": "Execute assessment", "command": "tirfirewall assess \"<CONFIG>\" -e <ENG_ID> --baseline <PROFILE>"},
    {"step": "8", "title": "Review findings & simulate flows", "command": "tirfirewall findings list -e <ENG_ID> | tirfirewall simulate ..."},
    {"step": "9", "title": "Validate evidence & audit integrity", "command": "tirfirewall evidence verify && tirfirewall audit verify"},
    {"step": "10", "title": "Run quality gate & generate report", "command": "tirfirewall report <ENG_ID> -f pdf,excel,html,csv,json"},
]


def translate_error_plain_language(exc: Exception) -> str:
    """Convert low-level parser/security exceptions into clear analyst-facing guidance."""
    msg = str(exc)
    low = msg.lower()
    if "unresolved" in low or "not found in uploaded" in low:
        return (
            f"Assessment incomplete: {msg} "
            "Upload the complete firewall configuration backup or validate the reference manually."
        )
    if "could not reliably identify vendor" in low:
        return (
            "Vendor auto-detection confidence was too low. Run `tirfirewall vendors` and re-run "
            "with `--vendor <adapter_id>` (e.g., fortinet, paloalto, cisco, checkpoint, f5)."
        )
    if "xxe" in low or "dtd" in low or "unsafe or malformed xml" in low:
        return (
            "Unsafe XML rejected: The uploaded file contains DTD/external entity declarations or malformed XML. "
            "Re-export a clean configuration backup without external references."
        )
    if "escapes allowed directory" in low or "zip-slip" in low:
        return "Security block: An unsafe path traversal entry was detected and rejected. Verify archive integrity."
    if "authorization" in low or "scope" in low:
        return (
            f"Scope/authorization guard blocked this action: {msg} "
            "Ensure a valid written authorization reference, approval window, and target scope are recorded."
        )
    return msg
