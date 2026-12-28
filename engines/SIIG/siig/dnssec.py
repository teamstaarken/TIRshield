"""DNSSEC validation helper for SIIG (offline dig +dnssec parser + opt-in live query)."""

from __future__ import annotations

import re
import shutil
import subprocess
from typing import Any

_DNSSEC_REC_RE = re.compile(r"\b(RRSIG|DNSKEY|NSEC3?|DS)\b")


def parse_dig_dnssec_output(domain: str, output: str) -> dict[str, Any]:
    """Parse output of `dig +dnssec <domain>` offline and flag missing DNSSEC records (CWE-345)."""
    found_records = sorted(set(_DNSSEC_REC_RE.findall(output)))
    ad_flag = bool(re.search(r"flags:.*\bad\b", output))
    enabled = bool(found_records or ad_flag)
    return {
        "domain": domain,
        "dnssec_enabled": enabled,
        "records_found": found_records,
        "ad_flag": ad_flag,
        "severity": "Info" if enabled else "Low",
        "cwe": None if enabled else "CWE-345",
        "summary": (
            f"DNSSEC records present for {domain}: {', '.join(found_records) or 'AD flag set'}."
            if enabled
            else f"DNSSEC not detected for {domain} (no RRSIG/DNSKEY/DS/NSEC records or AD flag)."
        ),
        "remediation": (
            None
            if enabled
            else "Enable DNSSEC signing at the authoritative DNS provider and publish DS records at the parent TLD."
        ),
    }


def check_dnssec_live(domain: str, *, opt_in: bool = False, timeout: float = 6.0) -> dict[str, Any]:
    """Opt-in live DNSSEC check using `dig +dnssec`; returns skipped status when offline/opt_in=False."""
    if not opt_in:
        return {"domain": domain, "status": "skipped", "reason": "opt_in=False (offline default)"}
    dig_bin = shutil.which("dig")
    if not dig_bin:
        return {"domain": domain, "status": "unavailable", "reason": "dig binary not installed"}
    res = subprocess.run([dig_bin, "+dnssec", domain], capture_output=True, text=True, timeout=timeout, check=False)
    parsed = parse_dig_dnssec_output(domain, res.stdout)
    parsed["status"] = "completed"
    return parsed
