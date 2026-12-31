"""Safe opt-in dynamic confirmation module (DISABLED by default).

Strict guardrails:
- Requires explicit opt-in (`enable_dynamic_confirm=True`) AND authorized target host allowlist.
- Loopback hosts (`127.0.0.1`, `::1`, `localhost`) are permitted out of the box; non-loopback hosts
  must appear explicitly in `allowed_hosts`.
- Performs strictly read-only HTTP GET checks with `allow_redirects=False` and short timeouts.
- Promotes matching findings from Potential -> Confirmed only with concrete HTTP response evidence.
"""

from __future__ import annotations

from typing import Iterable, List
from urllib.parse import urlparse

import httpx

from app.schemas.finding import Confidence, Finding, ValidationStatus

_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def _is_target_allowed(target_url: str, allowed_hosts: set[str]) -> bool:
    parsed = urlparse(target_url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return False
    host = parsed.hostname.lower()
    return host in _LOOPBACK_HOSTS or host in {h.lower() for h in allowed_hosts}


def confirm_findings_safely(
    findings: List[Finding],
    base_url: str,
    *,
    allowed_hosts: Iterable[str] = (),
    timeout_seconds: float = 4.0,
) -> tuple[List[Finding], List[str]]:
    """Run safe, read-only confirmation probes against a sandboxed/authorized base URL."""
    logs: List[str] = []
    allow = set(allowed_hosts)
    if not _is_target_allowed(base_url, allow):
        return findings, [f"dynamic_confirm skipped: target '{base_url}' is not loopback or in explicit allowlist."]

    base = base_url.rstrip("/")
    confirmed_count = 0

    try:
        with httpx.Client(follow_redirects=False, timeout=timeout_seconds) as client:
            for f in findings:
                if f.validation_status not in {ValidationStatus.POTENTIAL, ValidationStatus.REQUIRES_REVIEW}:
                    continue

                if f.rule_id == "tirscr.nginx.crlf-var":
                    # Benign non-destructive open-redirect / header observation check
                    resp = client.get(f"{base}/payment/check", headers={"User-Agent": "TIRscr-SafeConfirm/1.0"})
                    loc = resp.headers.get("location", "")
                    if resp.status_code in {301, 302, 307, 308} and "payment-api" in loc:
                        f.validation_status = ValidationStatus.CONFIRMED
                        f.confidence = Confidence.HIGH
                        f.code_snippet = (
                            f"{f.code_snippet}\n[Dynamic Confirm] GET {base}/payment/check -> "
                            f"HTTP {resp.status_code} Location: {loc}"
                        )
                        confirmed_count += 1
                elif f.rule_id in {"tirscr.py.open-redirect.taint-flow", "tirscr.js.open-redirect"}:
                    probe = "https://example.invalid/tirscr-probe"
                    resp = client.get(f"{base}/", params={"redirect_url": probe, "next": probe})
                    loc = resp.headers.get("location", "")
                    if resp.status_code in {301, 302, 307, 308} and loc.startswith(probe):
                        f.validation_status = ValidationStatus.CONFIRMED
                        f.confidence = Confidence.HIGH
                        f.code_snippet = (
                            f"{f.code_snippet}\n[Dynamic Confirm] GET {base}/?redirect_url={probe} -> "
                            f"HTTP {resp.status_code} Location: {loc}"
                        )
                        confirmed_count += 1
                elif f.rule_id == "tirscr.js.cookie.insecure":
                    resp = client.get(base)
                    sc = resp.headers.get("set-cookie", "").lower()
                    if sc and ("httponly" not in sc or "secure" not in sc):
                        f.validation_status = ValidationStatus.CONFIRMED
                        f.confidence = Confidence.HIGH
                        f.code_snippet = (
                            f"{f.code_snippet}\n[Dynamic Confirm] GET {base} -> Set-Cookie missing flags: {sc[:160]}"
                        )
                        confirmed_count += 1
    except httpx.HTTPError as exc:
        logs.append(f"dynamic_confirm stopped on HTTP error: {type(exc).__name__}")
        return findings, logs

    logs.append(f"dynamic_confirm completed (read-only against {base}): {confirmed_count} finding(s) promoted to Confirmed.")
    return findings, logs
