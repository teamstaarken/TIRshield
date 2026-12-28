"""Structured, redacted HTTP request/response evidence capture and safe reproduction builders."""

from __future__ import annotations

import httpx

from .redaction import redact_headers, redact_text, redact_url


def capture_http_exchange(
    request: httpx.Request,
    response: httpx.Response,
    *,
    max_body: int = 500,
) -> tuple[str, str]:
    """Capture compact, credential-masked HTTP request and response snippets for report evidence."""
    safe_url = redact_url(str(request.url))
    req_headers = redact_headers(dict(request.headers))
    req_lines = [f"{request.method} {safe_url}"]
    for k, v in list(req_headers.items())[:12]:
        req_lines.append(f"{k}: {v}")
    if request.content:
        body_preview = redact_text(request.content.decode("utf-8", errors="replace")[:max_body])
        req_lines.append("")
        req_lines.append(body_preview)

    resp_headers = redact_headers(dict(response.headers))
    resp_lines = [f"HTTP {response.status_code}"]
    for k, v in list(resp_headers.items())[:12]:
        resp_lines.append(f"{k}: {v}")
    if response.content:
        resp_preview = redact_text(response.text[:max_body])
        resp_lines.append("")
        resp_lines.append(resp_preview)

    return "\n".join(req_lines), "\n".join(resp_lines)


def build_repro_curl(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body: str | None = None,
) -> str:
    """Generate a reproducible cURL command with sensitive headers replaced by placeholders."""
    safe_url = redact_url(url)
    parts = ["curl", "-i", "-X", method.upper(), f"'{safe_url}'"]
    if headers:
        for k, v in redact_headers(headers).items():
            parts.extend(["-H", f"'{k}: {v}'"])
    if body:
        safe_body = redact_text(body).replace("'", "'\"'\"'")
        parts.extend(["--data-raw", f"'{safe_body}'"])
    return " ".join(parts)
