"""Mode 4: Manual Assessment Assistance — controlled endpoint repeater with redacted evidence."""

from __future__ import annotations

import json
import re
from typing import Any

from ..core.evidence import build_repro_curl, capture_http_exchange
from ..models import AuthContext
from ..probes import ScanContext, build_async_client, resolve_endpoint

_STACK_RE = re.compile(r"(Traceback \(most recent call last\):|SQLSyntaxErrorException|sqlite3\.OperationalError|ORA-\d{4,5})")
_PII_RE = re.compile(r"(?:\b[A-Z]{5}[0-9]{4}[A-Z]\b|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b)")


async def execute_manual_assist(
    *,
    target: str,
    endpoint: str,
    method: str = "GET",
    auth_ctx: AuthContext | None = None,
    custom_headers: dict[str, str] | None = None,
    body: str | None = None,
    category: str = "custom",
    verify_tls: bool = True,
    proxy: str | None = None,
    allowed_hosts: set[str] | None = None,
) -> dict[str, Any]:
    """
    Execute a single controlled Mode-4 analyst test request against a target endpoint
    with automatic credential masking, cURL generation, and passive signal extraction.
    """
    ctx = ScanContext(
        primary_auth=auth_ctx or AuthContext(),
        verify_tls=verify_tls,
        proxy=proxy,
        allowed_hosts=allowed_hosts,
    )
    url = resolve_endpoint(target, endpoint)
    req_method = method.strip().upper()
    extra_hdrs = dict(custom_headers or {})

    async with build_async_client(ctx, follow_redirects=False, headers=extra_hdrs) as client:
        if body and body.strip().startswith("{"):
            try:
                parsed_json = json.loads(body)
                resp = await client.request(req_method, url, json=parsed_json)
            except ValueError:
                resp = await client.request(req_method, url, content=body)
        elif body:
            resp = await client.request(req_method, url, content=body)
        else:
            resp = await client.request(req_method, url)

    req_ev, resp_ev = capture_http_exchange(resp.request, resp, max_body=1200)
    merged_hdrs = {**ctx.primary_auth.to_http_headers(), **extra_hdrs}
    repro_curl = build_repro_curl(req_method, url, headers=merged_hdrs, body=body)

    signals: list[str] = []
    if _STACK_RE.search(resp.text):
        signals.append("Verbose stack trace or database error signature observed in response.")
    if _PII_RE.search(resp.text):
        signals.append("Potential sensitive token or PAN identifier detected in response.")
    if resp.status_code >= 500:
        signals.append(f"Server returned HTTP {resp.status_code} error.")

    return {
        "category": category,
        "method": req_method,
        "url": url,
        "status_code": resp.status_code,
        "request_evidence": req_ev,
        "response_evidence": resp_ev,
        "reproduction_curl": repro_curl,
        "signals": signals,
    }
