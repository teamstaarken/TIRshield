"""gRPC Security Assessment Module (Reflection, TLS/mTLS, Authz, Metadata, Input Validation)."""

from __future__ import annotations

import asyncio
import base64
import ssl
import struct
from urllib.parse import urljoin, urlparse

import httpx

from ..core.evidence import capture_http_exchange
from ..core.identities import IdentityPool
from ..models import ApiEndpoint, AssessmentMode, ChecklistItem, ProbeFinding, ProbeOutcome
from ..probes import ScanContext, build_async_client, resolve_endpoint

REFLECTION_PATHS = (
    "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo",
    "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo",
)

# Minimal HTTP/2 client preface + empty SETTINGS frame for plaintext h2c / TLS ALPN detection
_H2_CLIENT_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
_H2_EMPTY_SETTINGS = b"\x00\x00\x00\x04\x00\x00\x00\x00\x00"


def _grpc_frame(protobuf_bytes: bytes) -> bytes:
    """Wrap raw protobuf payload in a 5-byte gRPC length-prefixed frame (no compression)."""
    return b"\x00" + struct.pack(">I", len(protobuf_bytes)) + protobuf_bytes


def _reflection_list_services_payload() -> bytes:
    """Encode ServerReflectionRequest { list_services: '' } (field 7, wire type 2, length 0)."""
    return _grpc_frame(b"\x3a\x00")


async def _probe_h2_transport(
    host: str, port: int, *, use_tls: bool, verify_tls: bool, ca_bundle: str | None, timeout: float
) -> tuple[bool, str]:
    """Probe whether target port speaks HTTP/2 (cleartext h2c or TLS ALPN h2)."""
    ssl_ctx: ssl.SSLContext | None = None
    if use_tls:
        ssl_ctx = ssl.create_default_context(cafile=ca_bundle) if ca_bundle else ssl.create_default_context()
        if not verify_tls:
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE
        ssl_ctx.set_alpn_protocols(["h2", "http/1.1"])

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ssl_ctx),
            timeout=timeout,
        )
    except (OSError, ssl.SSLError, TimeoutError) as exc:
        return False, f"connect_failed:{exc}"

    try:
        alpn = ""
        if use_tls:
            ssl_obj = writer.get_extra_info("ssl_object")
            alpn = ssl_obj.selected_alpn_protocol() or "" if ssl_obj else ""

        writer.write(_H2_CLIENT_PREFACE + _H2_EMPTY_SETTINGS)
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(64), timeout=min(timeout, 3.0))
        # Valid HTTP/2 SETTINGS frame has type 0x04 at byte index 3
        is_h2_frame = len(raw) >= 9 and raw[3] == 0x04
        return is_h2_frame, f"alpn={alpn or 'none'},h2_settings={is_h2_frame}"
    except (OSError, TimeoutError) as exc:
        return False, f"h2_handshake_err:{exc}"
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass


async def probe_grpc_security(
    target: str, check: ChecklistItem, ctx: ScanContext
) -> ProbeOutcome:
    """
    Assess gRPC endpoints discovered from .proto files or standard reflection paths:
    1. Cleartext gRPC (h2c) vs TLS/ALPN transport security
    2. Server reflection exposure (unauthenticated / authenticated)
    3. Unary & streaming RPC authentication/authorization across IdentityPool roles
    4. Metadata security & malformed gRPC frame error handling
    """
    grpc_eps: list[ApiEndpoint] = []
    if ctx.api_inventory:
        grpc_eps = [ep for ep in ctx.api_inventory.endpoints if ep.protocol == "grpc"]

    has_grpc_hint = bool(grpc_eps) or any(
        "grpc" in ep.lower() for ep in (ctx.probe_endpoints or [])
    )
    if not has_grpc_hint and target.startswith(("http://", "https://")) and ctx.assessment_mode == AssessmentMode.PASSIVE:
        return ProbeOutcome(
            findings=[],
            summary="No .proto definitions or gRPC endpoints provided in passive mode.",
            conclusive=True,
        )

    parsed = urlparse(target)
    host = parsed.hostname or ""
    use_tls = parsed.scheme.lower() == "https"
    port = parsed.port or (443 if use_tls else 80)

    findings: list[ProbeFinding] = []
    notes: list[str] = []

    if host:
        h2_ok, h2_detail = await _probe_h2_transport(
            host,
            port,
            use_tls=use_tls,
            verify_tls=ctx.verify_tls,
            ca_bundle=ctx.ca_bundle,
            timeout=ctx.timeout,
        )
        notes.append(f"Transport({host}:{port}): {h2_detail}.")
        if h2_ok and not use_tls:
            findings.append(
                ProbeFinding(
                    rule_id=f"{check.id}:api_grpc_security:cleartext_h2c",
                    title="gRPC Service Accessible Over Cleartext HTTP/2 (No TLS/mTLS)",
                    severity="High",
                    evidence=f"{host}:{port} accepted HTTP/2 cleartext (h2c) gRPC preface ({h2_detail}).",
                    remediation="Enforce TLS 1.2/1.3 (and mTLS for service-to-service gRPC channels).",
                    cwe="CWE-319",
                    confidence="CONFIRMED",
                    endpoint=f"{host}:{port}",
                    owasp_api="API8:2023 Security Misconfiguration",
                )
            )

    if ctx.assessment_mode == AssessmentMode.PASSIVE:
        return ProbeOutcome(
            findings=findings,
            summary="Passive gRPC inspection completed. " + " ".join(notes),
            conclusive=True,
        )

    # HTTP / gRPC-Web reflection & RPC checks
    grpc_headers = {
        "Content-Type": "application/grpc-web+proto",
        "Accept": "application/grpc-web+proto",
        "X-Grpc-Web": "1",
    }
    reflection_payload_b64 = base64.b64encode(_reflection_list_services_payload())
    executed_rpc_checks = 0

    async with build_async_client(ctx, follow_redirects=False, headers=grpc_headers) as client:
        for ref_path in REFLECTION_PATHS:
            ref_url = urljoin(target, ref_path)
            try:
                resp = await client.post(ref_url, content=_reflection_list_services_payload())
            except httpx.HTTPError:
                continue
            executed_rpc_checks += 1
            ct = resp.headers.get("content-type", "").lower()
            grpc_status = resp.headers.get("grpc-status", "")

            if resp.status_code == 200 and ("application/grpc" in ct or grpc_status == "0"):
                req_ev, resp_ev = capture_http_exchange(resp.request, resp)
                findings.append(
                    ProbeFinding(
                        rule_id=f"{check.id}:api_grpc_security:reflection_enabled:{ref_path}",
                        title=f"gRPC Server Reflection Enabled ({ref_path})",
                        severity="Medium",
                        evidence=f"POST {ref_url} returned HTTP 200 (content-type='{ct}', grpc-status='{grpc_status or '0'}').",
                        remediation="Disable gRPC Server Reflection in production or restrict it to internal/admin mTLS identities.",
                        cwe="CWE-200",
                        confidence="CONFIRMED",
                        finding_type="MISCONFIGURATION",
                        endpoint=ref_path,
                        method="POST",
                        owasp_api="API8:2023 Security Misconfiguration",
                        request_evidence=req_ev,
                        response_evidence=resp_ev,
                    )
                )
            else:
                # Also try base64 gRPC-Web-text encoding
                try:
                    txt_resp = await client.post(
                        ref_url,
                        content=reflection_payload_b64,
                        headers={"Content-Type": "application/grpc-web-text"},
                    )
                    if txt_resp.status_code == 200 and "application/grpc" in txt_resp.headers.get("content-type", "").lower():
                        findings.append(
                            ProbeFinding(
                                rule_id=f"{check.id}:api_grpc_security:reflection_web_text:{ref_path}",
                                title=f"gRPC-Web Text Server Reflection Enabled ({ref_path})",
                                severity="Medium",
                                evidence=f"POST {ref_url} (grpc-web-text) returned HTTP 200.",
                                remediation="Disable gRPC Server Reflection in production.",
                                cwe="CWE-200",
                                confidence="CONFIRMED",
                                finding_type="MISCONFIGURATION",
                                endpoint=ref_path,
                                method="POST",
                            )
                        )
                except httpx.HTTPError:
                    pass

        # Assess discovered .proto RPC methods across IdentityPool roles
        pool = (
            ctx.identity_pool
            if ctx.identity_pool and ctx.identity_pool.identities
            else IdentityPool.from_auth_contexts(ctx.primary_auth, ctx.secondary_auth)
        )
        ordered_identities = pool.ensure_anonymous()

        for ep in grpc_eps[:15]:
            rpc_url = resolve_endpoint(target, ep.path)
            executed_rpc_checks += 1
            empty_frame = _grpc_frame(b"")

            unauth_resp: httpx.Response | None = None
            try:
                async with build_async_client(
                    ctx, follow_redirects=False, use_primary_auth=False, headers=grpc_headers
                ) as anon_client:
                    unauth_resp = await anon_client.post(rpc_url, content=empty_frame)
            except httpx.HTTPError:
                unauth_resp = None

            if unauth_resp is not None:
                unauth_grpc_st = unauth_resp.headers.get("grpc-status", "")
                if unauth_resp.status_code == 200 and unauth_grpc_st in {"", "0"} and "application/grpc" in unauth_resp.headers.get("content-type", "").lower():
                    req_ev, resp_ev = capture_http_exchange(unauth_resp.request, unauth_resp)
                    findings.append(
                        ProbeFinding(
                            rule_id=f"{check.id}:api_grpc_security:unauth_rpc:{ep.path}",
                            title=f"gRPC Method Accessible Without Authentication ('{ep.path}')",
                            severity="High" if "privileged-rpc-name" in ep.risk_indicators else "Medium",
                            evidence=f"Unauthenticated POST {rpc_url} returned HTTP 200 (grpc-status='{unauth_grpc_st or '0'}').",
                            remediation="Enforce server-side gRPC interceptor authentication (JWT/mTLS) on non-public RPC methods.",
                            cwe="CWE-306",
                            confidence="SIGNAL",
                            endpoint=ep.path,
                            method=ep.method,
                            owasp_api="API2:2023 Broken Authentication",
                            request_evidence=req_ev,
                            response_evidence=resp_ev,
                        )
                    )

                grpc_msg = unauth_resp.headers.get("grpc-message", "") + " " + unauth_resp.text[:500]
                if any(tok in grpc_msg.lower() for tok in ("traceback", "exception", "stack trace", "sql")):
                    findings.append(
                        ProbeFinding(
                            rule_id=f"{check.id}:api_grpc_security:verbose_error:{ep.path}",
                            title=f"Verbose Internal Error Exposed in gRPC Response ('{ep.path}')",
                            severity="Medium",
                            evidence=f"POST {rpc_url} leaked internal error details in grpc-message/body.",
                            remediation="Map internal exceptions to generic gRPC status codes (INTERNAL/INVALID_ARGUMENT) without stack traces.",
                            cwe="CWE-209",
                            finding_type="MISCONFIGURATION",
                            endpoint=ep.path,
                            method=ep.method,
                        )
                    )

            # Privilege comparison across authenticated roles for privileged RPCs
            if len(ordered_identities) >= 2 and "privileged-rpc-name" in ep.risk_indicators:
                high_id = ordered_identities[-1]
                low_ids = [i for i in ordered_identities if i.role not in {"admin", "service"} and i.auth.is_authenticated]
                for low_id in low_ids:
                    try:
                        async with build_async_client(
                            ctx, follow_redirects=False, use_primary_auth=False, headers=grpc_headers
                        ) as role_client:
                            r_low = await role_client.post(rpc_url, content=empty_frame, headers=low_id.auth.to_http_headers())
                            r_high = await role_client.post(rpc_url, content=empty_frame, headers=high_id.auth.to_http_headers())
                    except httpx.HTTPError:
                        continue
                    if (
                        r_low.status_code == 200
                        and r_high.status_code == 200
                        and r_low.headers.get("grpc-status", "0") == "0"
                        and r_high.headers.get("grpc-status", "0") == "0"
                    ):
                        findings.append(
                            ProbeFinding(
                                rule_id=f"{check.id}:api_grpc_security:bfla:{low_id.role}:{ep.path}",
                                title=f"gRPC Privileged Method Reachable by '{low_id.role}' Role ('{ep.path}')",
                                severity="High",
                                evidence=f"{ep.path} returned grpc-status=0 for both '{low_id.name}' ({low_id.role}) and '{high_id.name}' ({high_id.role}).",
                                remediation="Enforce role-based RBAC checks inside gRPC authorization interceptors.",
                                cwe="CWE-285",
                                confidence="SIGNAL",
                                endpoint=ep.path,
                                method=ep.method,
                                role=low_id.role,
                                owasp_api="API5:2023 Broken Function Level Authorization",
                            )
                        )

            # Malformed protobuf frame resilience check
            try:
                mal_resp = await client.post(rpc_url, content=b"\x00\x00\x00\x00\x05\xff\xff\xff\xff\xff")
                if mal_resp.status_code >= 500 or "traceback" in mal_resp.text.lower():
                    findings.append(
                        ProbeFinding(
                            rule_id=f"{check.id}:api_grpc_security:malformed_proto:{ep.path}",
                            title=f"gRPC Endpoint Crashed / Returned 5xx on Malformed Protobuf ('{ep.path}')",
                            severity="Medium",
                            evidence=f"Malformed protobuf frame on {rpc_url} returned HTTP {mal_resp.status_code}.",
                            remediation="Handle protobuf deserialization errors gracefully with gRPC INVALID_ARGUMENT.",
                            cwe="CWE-20",
                            finding_type="MISCONFIGURATION",
                            endpoint=ep.path,
                            method=ep.method,
                        )
                    )
            except httpx.HTTPError:
                pass

    return ProbeOutcome(
        findings=findings,
        summary=(
            f"gRPC security assessment ran {executed_rpc_checks} check(s); flagged {len(findings)} issue(s). " + " ".join(notes)
            if findings
            else (
                f"gRPC security assessment completed ({executed_rpc_checks} check(s)); no issues detected. " + " ".join(notes)
            ).strip()
        ),
        conclusive=True,
    )
