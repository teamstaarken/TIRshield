"""Controlled Out-of-Band (OOB) Server-Side Request Forgery (SSRF) Verification Engine."""

from __future__ import annotations

import asyncio
import secrets
from dataclasses import dataclass, field
from typing import Any, Self
from urllib.parse import urlencode, urlparse

import httpx

from ..core.evidence import capture_http_exchange
from ..models import ApiEndpoint, AssessmentMode, ChecklistItem, ProbeFinding, ProbeOutcome
from ..probes import ScanContext, build_async_client, resolve_endpoint

SSRF_PARAM_NAMES = {
    "url",
    "uri",
    "callback",
    "callback_url",
    "webhook",
    "webhook_url",
    "redirect",
    "redirect_uri",
    "dest",
    "feed",
    "avatar",
    "avatar_url",
    "endpoint",
    "next",
    "return_url",
    "proxy",
    "image_url",
    "link",
    "target",
    "fetch",
}

_SSRF_FETCH_ERR_TOKENS = (
    "connection refused",
    "failed to connect",
    "name or service not known",
    "getaddrinfo failed",
    "econnrefused",
)


@dataclass
class RecordedCallback:
    path: str
    method: str
    peer: str
    raw_headers: str


@dataclass
class OOBCallbackServer:
    """Ephemeral local HTTP callback listener for controlled, non-destructive SSRF verification."""

    host: str = "127.0.0.1"
    port: int = 0
    callbacks: list[RecordedCallback] = field(default_factory=list)
    _server: asyncio.AbstractServer | None = None

    async def __aenter__(self) -> Self:
        self._server = await asyncio.start_server(self._handle_conn, self.host, self.port)
        sock = self._server.sockets[0]
        self.port = int(sock.getsockname()[1])
        return self

    async def __aexit__(self, *args: object) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    async def _handle_conn(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            data = await asyncio.wait_for(reader.read(4096), timeout=2.0)
            text = data.decode("utf-8", errors="replace")
            first_line = text.splitlines()[0] if text.splitlines() else ""
            parts = first_line.split(" ")
            method = parts[0] if len(parts) >= 1 else "GET"
            path = parts[1] if len(parts) >= 2 else "/"
            peer_info = writer.get_extra_info("peername")
            peer = f"{peer_info[0]}:{peer_info[1]}" if isinstance(peer_info, tuple) else "unknown"
            self.callbacks.append(
                RecordedCallback(path=path, method=method, peer=peer, raw_headers=text[:400])
            )
            body = b'{"tirweb_oob":"ok"}'
            resp = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: application/json\r\n"
                + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                + body
            )
            writer.write(resp)
            await writer.drain()
        except (OSError, TimeoutError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass


def _find_ssrf_candidates(ctx: ScanContext) -> list[tuple[ApiEndpoint, str, str]]:
    """Return (endpoint, location, param_name) candidates accepting URLs."""
    candidates: list[tuple[ApiEndpoint, str, str]] = []
    if ctx.api_inventory:
        for ep in ctx.api_inventory.endpoints:
            if ep.protocol != "rest":
                continue
            for p in ep.parameters:
                if p.name.lower() in SSRF_PARAM_NAMES or p.format == "uri":
                    candidates.append((ep, p.location, p.name))
            for bfield in ep.request_body_fields:
                if bfield.lower() in SSRF_PARAM_NAMES:
                    candidates.append((ep, "body", bfield))

    for raw_ep in ctx.probe_endpoints or []:
        parsed = urlparse(raw_ep)
        if parsed.query:
            for pair in parsed.query.split("&"):
                pname = pair.split("=", 1)[0]
                if pname.lower() in SSRF_PARAM_NAMES:
                    candidates.append(
                        (ApiEndpoint(path=parsed.path or "/", method="GET"), "query", pname)
                    )
    return candidates


async def probe_ssrf_oob(
    target: str, check: ChecklistItem, ctx: ScanContext
) -> ProbeOutcome:
    """
    OWASP API7:2023 (Server-Side Request Forgery):
    Use a controlled external callback URL (--ssrf-callback-url) or ephemeral local
    OOBCallbackServer to detect server-side URL fetching without touching internal prod resources.
    """
    if ctx.assessment_mode == AssessmentMode.PASSIVE:
        return ProbeOutcome(
            findings=[],
            summary="SKIPPED_PASSIVE_MODE: Controlled OOB SSRF probes skipped in passive mode.",
            conclusive=False,
        )

    candidates = _find_ssrf_candidates(ctx)
    if not candidates:
        return ProbeOutcome(
            findings=[],
            summary="No URL/webhook/redirect parameters discovered in API inventory or endpoints for SSRF testing.",
            conclusive=True,
        )

    findings: list[ProbeFinding] = []
    external_cb = getattr(ctx, "ssrf_callback_url", None)

    async def _run_with_base(cb_base: str, local_srv: OOBCallbackServer | None) -> int:
        tested = 0
        async with build_async_client(ctx, follow_redirects=False) as client:
            for ep, location, param_name in candidates[:12]:
                if location == "body" and ctx.assessment_mode != AssessmentMode.COMPREHENSIVE:
                    continue
                nonce = f"tirweb-ssrf-{secrets.token_hex(6)}"
                cb_url = f"{cb_base.rstrip('/')}/{nonce}"
                url = resolve_endpoint(target, ep.path)
                tested += 1

                try:
                    if location == "query" or ep.method == "GET":
                        resp = await client.get(f"{url}?{urlencode({param_name: cb_url})}")
                    else:
                        payload: dict[str, Any] = {param_name: cb_url}
                        resp = await client.request(ep.method, url, json=payload)
                except httpx.HTTPError:
                    continue

                if local_srv is not None:
                    await asyncio.sleep(0.05)
                    matched_cb = next((c for c in local_srv.callbacks if nonce in c.path), None)
                    if matched_cb is not None:
                        req_ev, resp_ev = capture_http_exchange(resp.request, resp)
                        findings.append(
                            ProbeFinding(
                                rule_id=f"{check.id}:api_ssrf_oob:confirmed:{ep.path}:{param_name}",
                                title=f"Confirmed SSRF via '{param_name}' on '{ep.path}'",
                                severity="Critical",
                                evidence=(
                                    f"{ep.method} {url} triggered an out-of-band {matched_cb.method} callback "
                                    f"to {cb_url} from {matched_cb.peer}."
                                ),
                                remediation="Validate URLs against an explicit scheme/domain allowlist, block private/loopback/link-local IP ranges after DNS resolution, and disable HTTP redirects.",
                                cwe="CWE-918",
                                confidence="CONFIRMED",
                                endpoint=ep.path,
                                method=ep.method,
                                owasp_api="API7:2023 Server Side Request Forgery",
                                request_evidence=req_ev,
                                response_evidence=resp_ev,
                            )
                        )
                        continue

                if "tirweb_oob" in resp.text or any(tok in resp.text.lower() for tok in _SSRF_FETCH_ERR_TOKENS):
                    req_ev, resp_ev = capture_http_exchange(resp.request, resp)
                    findings.append(
                        ProbeFinding(
                            rule_id=f"{check.id}:api_ssrf_oob:signal:{ep.path}:{param_name}",
                            title=f"Server-Side URL Fetch / SSRF Signal via '{param_name}' on '{ep.path}'",
                            severity="High",
                            evidence=f"{ep.method} {url} exhibited server-side outbound fetch behavior for parameter '{param_name}'.",
                            remediation="Enforce strict URL allowlists and network egress controls on server-side fetchers.",
                            cwe="CWE-918",
                            confidence="SIGNAL",
                            endpoint=ep.path,
                            method=ep.method,
                            owasp_api="API7:2023 Server Side Request Forgery",
                            request_evidence=req_ev,
                            response_evidence=resp_ev,
                        )
                    )
        return tested

    if external_cb:
        tested_count = await _run_with_base(str(external_cb), None)
    else:
        async with OOBCallbackServer() as local_oob:
            tested_count = await _run_with_base(local_oob.base_url, local_oob)

    return ProbeOutcome(
        findings=findings,
        summary=(
            f"SSRF OOB verifier tested {tested_count} URL parameter(s); flagged {len(findings)} issue(s)."
            if findings
            else f"SSRF OOB verifier tested {tested_count} URL parameter(s); no outbound callbacks or fetch signals observed."
        ),
        conclusive=tested_count > 0,
    )
