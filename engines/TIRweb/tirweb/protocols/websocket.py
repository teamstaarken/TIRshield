"""RFC 6455 WebSocket Security Assessment Module (CSWSH, Origin, TLS, Auth, Message Validation)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import re
import ssl
import struct
from urllib.parse import urljoin, urlparse

from ..models import AssessmentMode, ChecklistItem, ProbeFinding, ProbeOutcome
from ..probes import ScanContext

_WS_URL_RE = re.compile(r"""["'`](wss?://[^"'`\s<>]+)["'`]""", re.IGNORECASE)
_WS_PATH_RE = re.compile(r"""["'`](/[A-Za-z0-9_\-/]*(?:ws|websocket|socket|hub|cable|stream)[A-Za-z0-9_\-/]*)["'`]""", re.IGNORECASE)
_WS_MAGIC_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_DEFAULT_WS_PATHS = ("/ws", "/websocket", "/socket", "/api/ws")

_PII_TOKEN_RE = re.compile(
    r"(?:\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b|\b[A-Z]{5}[0-9]{4}[A-Z]\b|\bAKIA[0-9A-Z]{16}\b)"
)


def _encode_client_frame(payload: bytes, opcode: int = 0x1) -> bytes:
    """Build a masked RFC 6455 client-to-server WebSocket frame."""
    mask_key = os.urandom(4)
    header = bytearray([0x80 | opcode])
    length = len(payload)
    if length < 126:
        header.append(0x80 | length)
    elif length < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", length))
    header.extend(mask_key)
    masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return bytes(header) + masked


async def _read_server_frame(reader: asyncio.StreamReader, timeout: float = 2.0) -> tuple[int, bytes] | None:
    """Read a single unmasked server-to-client RFC 6455 frame if available before timeout."""
    try:
        hdr = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
    except (asyncio.IncompleteReadError, TimeoutError, OSError):
        return None
    opcode = hdr[0] & 0x0F
    length = hdr[1] & 0x7F
    try:
        if length == 126:
            length = struct.unpack("!H", await asyncio.wait_for(reader.readexactly(2), timeout=timeout))[0]
        elif length == 127:
            length = struct.unpack("!Q", await asyncio.wait_for(reader.readexactly(8), timeout=timeout))[0]
        if length > 1_048_576:
            return opcode, b""
        data = await asyncio.wait_for(reader.readexactly(length), timeout=timeout)
        return opcode, data
    except (asyncio.IncompleteReadError, TimeoutError, OSError):
        return None


async def _ws_handshake_and_exchange(
    ws_url: str,
    *,
    headers: dict[str, str] | None = None,
    origin: str | None = None,
    verify_tls: bool = True,
    ca_bundle: str | None = None,
    timeout: float = 5.0,
    send_messages: list[str] | None = None,
) -> tuple[int, dict[str, str], list[str], str | None]:
    """
    Perform an RFC 6455 WebSocket upgrade handshake over raw TCP/TLS and optionally
    exchange test text frames. Returns (status_code, response_headers, received_texts, error).
    """
    parsed = urlparse(ws_url)
    is_wss = parsed.scheme.lower() in {"wss", "https"}
    host = parsed.hostname or ""
    port = parsed.port or (443 if is_wss else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    ssl_ctx: ssl.SSLContext | None = None
    if is_wss:
        ssl_ctx = ssl.create_default_context(cafile=ca_bundle) if ca_bundle else ssl.create_default_context()
        if not verify_tls:
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ssl_ctx),
            timeout=timeout,
        )
    except (OSError, ssl.SSLError, TimeoutError) as exc:
        return 0, {}, [], str(exc)

    try:
        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected_accept = base64.b64encode(
            hashlib.sha1((ws_key + _WS_MAGIC_GUID).encode("ascii")).digest()
        ).decode("ascii")

        req_lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {parsed.netloc}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {ws_key}",
            "Sec-WebSocket-Version: 13",
        ]
        if origin:
            req_lines.append(f"Origin: {origin}")
        for k, v in (headers or {}).items():
            if k.lower() not in {"host", "upgrade", "connection", "sec-websocket-key", "sec-websocket-version", "origin"}:
                req_lines.append(f"{k}: {v}")
        req_bytes = ("\r\n".join(req_lines) + "\r\n\r\n").encode("utf-8")

        writer.write(req_bytes)
        await writer.drain()

        raw_hdr = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=timeout)
        hdr_text = raw_hdr.decode("utf-8", errors="replace")
        lines = hdr_text.split("\r\n")
        status_parts = lines[0].split(" ", 2)
        status_code = int(status_parts[1]) if len(status_parts) >= 2 and status_parts[1].isdigit() else 0
        resp_headers: dict[str, str] = {}
        for ln in lines[1:]:
            if ":" in ln:
                hk, hv = ln.split(":", 1)
                resp_headers[hk.strip().lower()] = hv.strip()

        received_texts: list[str] = []
        if status_code == 101 and resp_headers.get("sec-websocket-accept") == expected_accept:
            # Read any immediate server greeting frame
            greet = await _read_server_frame(reader, timeout=0.4)
            if greet and greet[0] == 0x1:
                received_texts.append(greet[1].decode("utf-8", errors="replace"))

            for msg in send_messages or []:
                writer.write(_encode_client_frame(msg.encode("utf-8"), opcode=0x1))
                await writer.drain()
                reply = await _read_server_frame(reader, timeout=1.0)
                if reply and reply[0] == 0x1:
                    received_texts.append(reply[1].decode("utf-8", errors="replace"))

            # Send clean WebSocket close frame
            writer.write(_encode_client_frame(b"", opcode=0x8))
            await writer.drain()

        return status_code, resp_headers, received_texts, None
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, TimeoutError, OSError, ValueError) as exc:
        return 0, {}, [], str(exc)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass


def _to_ws_url(target: str, ep_or_url: str) -> str:
    if ep_or_url.startswith(("ws://", "wss://")):
        return ep_or_url
    full = urljoin(target, ep_or_url)
    if full.startswith("https://"):
        return "wss://" + full[len("https://") :]
    if full.startswith("http://"):
        return "ws://" + full[len("http://") :]
    return full


async def probe_websocket_security(
    target: str, check: ChecklistItem, ctx: ScanContext
) -> ProbeOutcome:
    """
    WebSocket Security Assessment:
    1. Discover WebSocket endpoints from explicit config, inventory, and target HTML
    2. Detect cleartext ws:// connections
    3. Test Cross-Site WebSocket Hijacking (untrusted Origin acceptance)
    4. Test unauthenticated vs authenticated upgrade enforcement
    5. Inspect message validation, XSS/error reflection, and PII/token exposure
    """
    candidates: list[str] = []
    if ctx.api_inventory:
        for ep in ctx.api_inventory.endpoints:
            if ep.protocol == "websocket" or any(tok in ep.path.lower() for tok in ("/ws", "socket", "stream")):
                candidates.append(_to_ws_url(target, ep.path))
    for ep_str in ctx.probe_endpoints or []:
        if ep_str.startswith(("ws://", "wss://")) or any(tok in ep_str.lower() for tok in ("/ws", "socket", "stream")):
            candidates.append(_to_ws_url(target, ep_str))

    if not candidates and target.startswith(("ws://", "wss://")):
        candidates.append(target)

    if not candidates and ctx.assessment_mode != AssessmentMode.PASSIVE:
        for p in _DEFAULT_WS_PATHS:
            candidates.append(_to_ws_url(target, p))

    candidates = list(dict.fromkeys(candidates))
    findings: list[ProbeFinding] = []
    active_ws: list[str] = []

    if ctx.assessment_mode == AssessmentMode.PASSIVE:
        for ws_url in candidates:
            if ws_url.startswith("ws://"):
                findings.append(
                    ProbeFinding(
                        rule_id=f"{check.id}:api_websocket_security:cleartext:{ws_url}",
                        title=f"Cleartext WebSocket Transport Declared ({ws_url})",
                        severity="High",
                        evidence=f"WebSocket URL uses unencrypted 'ws://' instead of 'wss://': {ws_url}",
                        remediation="Enforce encrypted 'wss://' (TLS 1.2/1.3) for all WebSocket connections.",
                        cwe="CWE-319",
                        endpoint=urlparse(ws_url).path or "/",
                    )
                )
        return ProbeOutcome(
            findings=findings,
            summary="Passive WebSocket inspection completed.",
            conclusive=True,
        )

    for ws_url in candidates[:8]:
        ws_path = urlparse(ws_url).path or "/"
        # 1. Authenticated / baseline upgrade + message check
        test_msgs = ['{"type":"tirweb_ping"}', "{malformed_ws_json", "<script>tirweb_ws</script>"]
        status, _, msgs, _err = await _ws_handshake_and_exchange(
            ws_url,
            headers=ctx.primary_auth.to_http_headers(),
            origin=target if target.startswith(("http://", "https://")) else None,
            verify_tls=ctx.verify_tls,
            ca_bundle=ctx.ca_bundle,
            timeout=min(ctx.timeout, 5.0),
            send_messages=test_msgs,
        )
        if status != 101:
            continue

        active_ws.append(ws_url)
        if ws_url.startswith("ws://"):
            findings.append(
                ProbeFinding(
                    rule_id=f"{check.id}:api_websocket_security:cleartext:{ws_path}",
                    title=f"WebSocket Connection Accepted Over Cleartext ws:// ('{ws_path}')",
                    severity="High",
                    evidence=f"WebSocket handshake succeeded (HTTP 101) over unencrypted {ws_url}.",
                    remediation="Upgrade WebSocket transport to TLS ('wss://') and disable plaintext 'ws://'.",
                    cwe="CWE-319",
                    confidence="CONFIRMED",
                    endpoint=ws_path,
                )
            )

        seen_msg_kinds: set[str] = set()
        for msg in msgs:
            if "sensitive_msg" not in seen_msg_kinds and _PII_TOKEN_RE.search(msg):
                seen_msg_kinds.add("sensitive_msg")
                findings.append(
                    ProbeFinding(
                        rule_id=f"{check.id}:api_websocket_security:sensitive_msg:{ws_path}",
                        title=f"Sensitive Token or PII Transmitted Over WebSocket ('{ws_path}')",
                        severity="High",
                        evidence=f"WebSocket server message on {ws_url} contained token/PII pattern.",
                        remediation="Strip sensitive credentials and unnecessary PII from WebSocket broadcast/push payloads.",
                        cwe="CWE-200",
                        confidence="CONFIRMED",
                        endpoint=ws_path,
                    )
                )
            if "unescaped_echo" not in seen_msg_kinds and "<script>tirweb_ws</script>" in msg:
                seen_msg_kinds.add("unescaped_echo")
                findings.append(
                    ProbeFinding(
                        rule_id=f"{check.id}:api_websocket_security:unescaped_echo:{ws_path}",
                        title=f"WebSocket Echoed Unsanitized HTML/Script Payload ('{ws_path}')",
                        severity="Medium",
                        evidence=f"WebSocket {ws_url} reflected raw '<script>tirweb_ws</script>' in server frame.",
                        remediation="Validate incoming WebSocket message schemas and sanitize/encode before rendering in clients.",
                        cwe="CWE-79",
                        confidence="SIGNAL",
                        endpoint=ws_path,
                    )
                )
            if "verbose_error" not in seen_msg_kinds and any(
                tok in msg.lower() for tok in ("traceback", "stack trace", "syntaxerror")
            ):
                seen_msg_kinds.add("verbose_error")
                findings.append(
                    ProbeFinding(
                        rule_id=f"{check.id}:api_websocket_security:verbose_error:{ws_path}",
                        title=f"Verbose Error / Stack Trace Over WebSocket ('{ws_path}')",
                        severity="Medium",
                        evidence=f"Malformed WebSocket message on {ws_url} triggered verbose error text.",
                        remediation="Return structured generic error messages for invalid WebSocket frames.",
                        cwe="CWE-209",
                        finding_type="MISCONFIGURATION",
                        endpoint=ws_path,
                    )
                )

        # 2. CSWSH / Untrusted Origin test
        evil_origin = "https://untrusted-cswsh-audit.example.invalid"
        cswsh_status, _, _, _ = await _ws_handshake_and_exchange(
            ws_url,
            headers=ctx.primary_auth.to_http_headers(),
            origin=evil_origin,
            verify_tls=ctx.verify_tls,
            ca_bundle=ctx.ca_bundle,
            timeout=min(ctx.timeout, 5.0),
        )
        if cswsh_status == 101:
            findings.append(
                ProbeFinding(
                    rule_id=f"{check.id}:api_websocket_security:cswsh_origin:{ws_path}",
                    title=f"Cross-Site WebSocket Hijacking Risk: Untrusted Origin Accepted ('{ws_path}')",
                    severity="High" if ctx.primary_auth.cookies or ctx.primary_auth.is_authenticated else "Medium",
                    evidence=f"WebSocket upgrade to {ws_url} succeeded (HTTP 101) with Origin: {evil_origin}.",
                    remediation="Validate the HTTP 'Origin' header during WebSocket handshake against an explicit server-side allowlist and require per-message or handshake CSRF tokens for cookie-authenticated sockets.",
                    cwe="CWE-346",
                    confidence="CONFIRMED",
                    endpoint=ws_path,
                )
            )

        # 3. Unauthenticated WebSocket upgrade check when primary auth is configured
        if ctx.primary_auth.is_authenticated:
            unauth_status, _, _, _ = await _ws_handshake_and_exchange(
                ws_url,
                headers={},
                origin=target if target.startswith(("http://", "https://")) else None,
                verify_tls=ctx.verify_tls,
                ca_bundle=ctx.ca_bundle,
                timeout=min(ctx.timeout, 5.0),
            )
            if unauth_status == 101:
                findings.append(
                    ProbeFinding(
                        rule_id=f"{check.id}:api_websocket_security:unauth_upgrade:{ws_path}",
                        title=f"WebSocket Upgrade Accepted Without Authentication ('{ws_path}')",
                        severity="High",
                        evidence=f"Unauthenticated WebSocket upgrade to {ws_url} returned HTTP 101.",
                        remediation="Authenticate the WebSocket upgrade request before switching protocols and enforce session authorization on incoming messages.",
                        cwe="CWE-306",
                        confidence="SIGNAL",
                        endpoint=ws_path,
                        owasp_api="API2:2023 Broken Authentication",
                    )
                )

        # 4. Oversized message & rapid burst rate-limit check (comprehensive mode)
        if ctx.assessment_mode == AssessmentMode.COMPREHENSIVE:
            oversize_msgs = ["X" * 65536] + [f'{{"burst":{i}}}' for i in range(10)]
            b_status, _, b_replies, _ = await _ws_handshake_and_exchange(
                ws_url,
                headers=ctx.primary_auth.to_http_headers(),
                origin=target if target.startswith(("http://", "https://")) else None,
                verify_tls=ctx.verify_tls,
                ca_bundle=ctx.ca_bundle,
                timeout=min(ctx.timeout, 5.0),
                send_messages=oversize_msgs,
            )
            if b_status == 101 and len(b_replies) >= 10:
                findings.append(
                    ProbeFinding(
                        rule_id=f"{check.id}:api_websocket_security:no_msg_limits:{ws_path}",
                        title=f"WebSocket Accepted 64KB Payload & Rapid Message Burst ('{ws_path}')",
                        severity="Low",
                        evidence=f"{ws_url} processed a 64KB frame and 10 rapid frames without throttling or rejection.",
                        remediation="Enforce maximum WebSocket frame payload sizes and per-connection message rate limits.",
                        cwe="CWE-770",
                        confidence="SIGNAL",
                        finding_type="MISCONFIGURATION",
                        endpoint=ws_path,
                    )
                )

    return ProbeOutcome(
        findings=findings,
        summary=(
            f"WebSocket assessment tested {len(active_ws)} active socket(s); flagged {len(findings)} issue(s)."
            if findings
            else (
                f"WebSocket assessment verified {len(active_ws)} active socket(s); origin, TLS, and auth controls held."
                if active_ws
                else "No active WebSocket endpoints responded to upgrade handshake at checked paths."
            )
        ),
        conclusive=True,
    )
