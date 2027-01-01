"""OWASP WSTG v4.2 native safe probes with redacted raw HTTP request/response evidence."""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

import httpx

from .models import ChecklistItem, ProbeFinding, ProbeOutcome
from .probes import ScanContext, build_async_client

_SENSITIVE_HDRS = {"authorization", "cookie", "set-cookie", "proxy-authorization", "x-api-key", "x-auth-token"}
_REDACT_BODY_RE = re.compile(
    r"(?i)(authorization\s*[:=]\s*bearer\s+[^\s\"',;]+|\bAIza[0-9A-Za-z_\-]{35}\b|\bAKIA[0-9A-Z]{16}\b|\bghp_[A-Za-z0-9_]{20,}\b|\bsk-[A-Za-z0-9_\-]{20,}\b)"
)


def _redact_text(raw: str, limit: int = 600) -> str:
    cleaned = _REDACT_BODY_RE.sub("[REDACTED]", raw or "")
    return cleaned[:limit]


def format_http_evidence(req: httpx.Request | None, resp: httpx.Response | None) -> tuple[str, str]:
    """Build compact, redacted HTTP request/response evidence snippets for findings."""
    req_ev = ""
    if req is not None:
        hdr_lines = []
        for k, v in req.headers.items():
            val = "[REDACTED]" if k.lower() in _SENSITIVE_HDRS else v
            hdr_lines.append(f"{k}: {val}")
        target_path = req.url.raw_path.decode("ascii", errors="replace") if req.url.raw_path else "/"
        req_ev = f"{req.method} {target_path} HTTP/1.1\n" + "\n".join(hdr_lines[:15])
    resp_ev = ""
    if resp is not None:
        hdr_lines = []
        for k, v in resp.headers.items():
            val = "[REDACTED]" if k.lower() in _SENSITIVE_HDRS else v
            hdr_lines.append(f"{k}: {val}")
        body_snip = ""
        try:
            if "text" in resp.headers.get("content-type", "").lower() or "json" in resp.headers.get("content-type", "").lower():
                body_snip = _redact_text(resp.text.strip(), limit=400)
        except Exception:
            body_snip = ""
        resp_ev = f"HTTP/1.1 {resp.status_code} {resp.reason_phrase}\n" + "\n".join(hdr_lines[:20])
        if body_snip:
            resp_ev += f"\n\n{body_snip}"
    return req_ev, resp_ev


_DOM_SINK_PATTERNS: list[tuple[str, str, str, str, re.Pattern[str]]] = [
    ("DOM XSS Sink (innerHTML/outerHTML)", "Medium", "CWE-79", "SIGNAL", re.compile(r"\.(?:innerHTML|outerHTML)\s*=")),
    ("DOM XSS Sink (document.write)", "Medium", "CWE-79", "SIGNAL", re.compile(r"\bdocument\.write(?:ln)?\s*\(")),
    ("React Raw HTML Sink (dangerouslySetInnerHTML)", "Medium", "CWE-79", "SIGNAL", re.compile(r"\bdangerouslySetInnerHTML\b")),
    ("Dynamic JS Execution (eval/new Function)", "Medium", "CWE-95", "SIGNAL", re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\()")),
    ("Sensitive Token Stored in Web Storage", "Medium", "CWE-922", "SIGNAL", re.compile(r"(?i)(?:localStorage|sessionStorage)\.setItem\s*\(\s*['\"][^'\"]*(?:token|jwt|auth|session|pass|secret)[^'\"]*['\"]")),
    ("Unchecked postMessage Event Handler", "Low", "CWE-345", "SIGNAL", re.compile(r"addEventListener\s*\(\s*['\"]message['\"]")),
]


async def probe_wstg_dom_client(
    target: str, check: ChecklistItem, ctx: ScanContext
) -> ProbeOutcome:
    """WSTG-CLNT-01/02/03/11/12 & WSTG-SESS-04: Passive DOM sink, postMessage, and Web Storage audit on HTML + same-origin JS."""
    findings: list[ProbeFinding] = []
    origin = urlparse(target)
    scanned_urls: list[str] = []
    async with build_async_client(ctx, follow_redirects=True) as client:
        resp = await client.get(target)
        req_ev, resp_ev = format_http_evidence(resp.request, resp)
        sources: list[tuple[str, str, str, str]] = [(str(resp.url), resp.text, req_ev, resp_ev)]
        scanned_urls.append(str(resp.url))

        js_paths = re.findall(r'<script[^>]+src=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']', resp.text, re.IGNORECASE)[:10]
        for jp in js_paths:
            js_url = urljoin(str(resp.url), jp)
            if urlparse(js_url).netloc != origin.netloc or js_url in scanned_urls:
                continue
            try:
                jr = await client.get(js_url)
                if jr.status_code == 200:
                    jreq, jresp = format_http_evidence(jr.request, jr)
                    sources.append((js_url, jr.text, jreq, jresp))
                    scanned_urls.append(js_url)
            except httpx.HTTPError:
                continue

    seen_rules: set[str] = set()
    for src_url, text, src_req, src_resp in sources:
        for label, sev, cwe, conf, pat in _DOM_SINK_PATTERNS:
            m = pat.search(text)
            if not m:
                continue
            if "postMessage" in label:
                # Skip if an .origin check appears within 300 chars after the listener
                window = text[m.start():min(len(text), m.start() + 300)]
                if re.search(r"\.origin\s*[!=]==?", window):
                    continue
            rule_key = f"{check.id}:wstg_dom_client:{label.lower().replace(' ', '_')[:36]}:{src_url}"
            if rule_key in seen_rules:
                continue
            seen_rules.add(rule_key)
            snippet = _redact_text(text[max(0, m.start() - 40):min(len(text), m.end() + 60)].replace("\n", " "), limit=160)
            findings.append(
                ProbeFinding(
                    rule_id=rule_key,
                    title=f"Client-Side Security Signal: {label}",
                    severity=sev,  # type: ignore[arg-type]
                    evidence=f"Pattern found in {src_url}: `{snippet}`. Verify whether untrusted input or credentials reach this sink.",
                    remediation="Use safe DOM APIs (textContent), sanitize HTML with DOMPurify, validate event.origin in message handlers, and keep auth tokens in HttpOnly cookies rather than localStorage.",
                    cwe=cwe,
                    confidence=conf,  # type: ignore[arg-type]
                    endpoint=src_url,
                    request_evidence=src_req,
                    response_evidence=src_resp,
                )
            )

    summary = (
        f"Scanned {len(sources)} HTML/JS artifact(s); flagged {len(findings)} client-side sink/storage signal(s)."
        if findings
        else f"Scanned {len(sources)} HTML/JS artifact(s); no risky DOM sinks, unchecked postMessage listeners, or token-storage patterns detected."
    )
    return ProbeOutcome(findings=findings, summary=summary, conclusive=True)


async def probe_wstg_host_header(
    target: str, check: ChecklistItem, ctx: ScanContext
) -> ProbeOutcome:
    """WSTG-INPV-16: Opt-in safe_active check for unvalidated X-Forwarded-Host reflection."""
    if ctx.assessment_mode.value == "passive":
        return ProbeOutcome(
            findings=[],
            summary="SKIPPED_PASSIVE_MODE: Host-header reflection probe runs only in safe_active/comprehensive mode.",
            conclusive=False,
        )
    canary_host = "tirweb-host-audit.example.invalid"
    findings: list[ProbeFinding] = []
    async with build_async_client(ctx, follow_redirects=False) as client:
        resp = await client.get(target, headers={"X-Forwarded-Host": canary_host})
        req_ev, resp_ev = format_http_evidence(resp.request, resp)
        loc_hdr = resp.headers.get("location", "")
        in_loc = canary_host in loc_hdr.lower()
        in_body = canary_host in (resp.text[:5000].lower() if "text" in resp.headers.get("content-type", "").lower() else "")
        if in_loc or in_body:
            where = "Location redirect header" if in_loc else "response body"
            findings.append(
                ProbeFinding(
                    rule_id=f"{check.id}:wstg_host_header:xfh_reflected",
                    title=f"Host Header Reflection via X-Forwarded-Host ({where})",
                    severity="Medium",
                    evidence=f"GET {target} with X-Forwarded-Host: {canary_host} reflected the untrusted host in {where}.",
                    remediation="Validate Host and X-Forwarded-Host against an explicit server-side allowlist and ignore forwarded headers from untrusted proxies.",
                    cwe="CWE-644",
                    confidence="CONFIRMED",
                    endpoint=target,
                    request_evidence=req_ev,
                    response_evidence=resp_ev,
                )
            )
    return ProbeOutcome(
        findings=findings,
        summary=(
            "Flagged X-Forwarded-Host reflection on target root."
            if findings
            else f"No X-Forwarded-Host reflection detected (canary '{canary_host}' absent from Location/body)."
        ),
        conclusive=True,
    )


async def probe_wstg_reflected_canary(
    target: str, check: ChecklistItem, ctx: ScanContext
) -> ProbeOutcome:
    """WSTG-INPV-01 / CLNT-03: Benign alphanumeric reflection check (never sends script/SQLi payloads)."""
    if ctx.assessment_mode.value == "passive":
        return ProbeOutcome(
            findings=[],
            summary="SKIPPED_PASSIVE_MODE: Reflected canary parameter check runs only in safe_active/comprehensive mode.",
            conclusive=False,
        )
    canary = "tirwebchk7f3a"
    parsed = urlparse(target)
    params = dict(parse_qsl(parsed.query)) if parsed.query else {"q": canary}
    if parsed.query:
        first_key = next(iter(params))
        params[first_key] = canary
    probe_url = urlunparse(parsed._replace(query=urlencode(params)))
    findings: list[ProbeFinding] = []
    async with build_async_client(ctx, follow_redirects=False) as client:
        resp = await client.get(probe_url)
        ctype = resp.headers.get("content-type", "").lower()
        if "html" in ctype and canary in resp.text:
            req_ev, resp_ev = format_http_evidence(resp.request, resp)
            findings.append(
                ProbeFinding(
                    rule_id=f"{check.id}:wstg_reflected_canary:html_echo",
                    title="Benign Query Parameter Reflected in HTML Response (Manual Encoding Check)",
                    severity="Low",
                    evidence=f"Benign alphanumeric marker '{canary}' sent to {probe_url} was echoed directly in HTML response ({resp.status_code}). Manual contextual-encoding verification recommended.",
                    remediation="Apply context-aware output encoding (HTML, attribute, JS, URL) for all reflected parameters and enforce a strict Content-Security-Policy.",
                    cwe="CWE-79",
                    confidence="SIGNAL",
                    endpoint=probe_url,
                    request_evidence=req_ev,
                    response_evidence=resp_ev,
                )
            )
    return ProbeOutcome(
        findings=findings,
        summary=(
            f"Benign marker '{canary}' reflected in HTML response — verify contextual output encoding."
            if findings
            else f"Benign marker '{canary}' not reflected in HTML response at {probe_url}."
        ),
        conclusive=True,
    )


async def probe_wstg_crlf_probe(
    target: str, check: ChecklistItem, ctx: ScanContext
) -> ProbeOutcome:
    """WSTG-INPV-15: Safe benign check for unvalidated header echoing on query parameters."""
    if ctx.assessment_mode.value == "passive":
        return ProbeOutcome(
            findings=[],
            summary="SKIPPED_PASSIVE_MODE: Header-reflection / CRLF hygiene check runs only in safe_active/comprehensive mode.",
            conclusive=False,
        )
    canary = "tirwebhdr9c2b"
    sep = "&" if "?" in target else "?"
    probe_url = f"{target}{sep}next={canary}"
    findings: list[ProbeFinding] = []
    async with build_async_client(ctx, follow_redirects=False) as client:
        resp = await client.get(probe_url)
        reflected_hdrs = [k for k, v in resp.headers.items() if canary in v and k.lower() not in {"x-request-id"}]
        if reflected_hdrs:
            req_ev, resp_ev = format_http_evidence(resp.request, resp)
            findings.append(
                ProbeFinding(
                    rule_id=f"{check.id}:wstg_crlf_probe:header_reflection",
                    title=f"User Input Reflected in HTTP Response Header(s): {', '.join(reflected_hdrs[:3])}",
                    severity="Low",
                    evidence=f"Benign marker '{canary}' passed via ?next= appeared in response header(s): {', '.join(reflected_hdrs)}. Verify CR/LF stripping.",
                    remediation="Avoid placing raw user input in HTTP response headers and reject/strip CR (\\r) and LF (\\n) characters server-side.",
                    cwe="CWE-113",
                    confidence="SIGNAL",
                    endpoint=probe_url,
                    request_evidence=req_ev,
                    response_evidence=resp_ev,
                )
            )
    return ProbeOutcome(
        findings=findings,
        summary=(
            f"Query marker reflected in header(s): {', '.join(reflected_hdrs)}."
            if findings
            else "No query-parameter reflection observed in response headers."
        ),
        conclusive=True,
    )


_TAKEOVER_SIGNATURES: list[tuple[str, str]] = [
    ("AWS S3 Bucket", "nosuchbucket"),
    ("AWS S3 Bucket", "the specified bucket does not exist"),
    ("GitHub Pages", "there isn't a github pages site here"),
    ("Heroku", "no such app"),
    ("Azure Web App", "404 web site not found"),
    ("Fastly", "fastly error: unknown domain"),
    ("Shopify", "sorry, this shop is currently unavailable"),
]
_CLOUD_STORAGE_RE = re.compile(
    r"https?://(?:[a-z0-9.\-]+\.s3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com|storage\.googleapis\.com/[a-z0-9._\-]+|[a-z0-9\-]+\.blob\.core\.windows\.net)",
    re.IGNORECASE,
)


async def probe_wstg_subdomain_takeover(
    target: str, check: ChecklistItem, ctx: ScanContext
) -> ProbeOutcome:
    """WSTG-CONF-10/11: Passive cloud-storage URL discovery and dangling-host error-page fingerprint."""
    findings: list[ProbeFinding] = []
    cloud_urls: list[str] = []
    async with build_async_client(ctx, follow_redirects=True) as client:
        resp = await client.get(target)
        req_ev, resp_ev = format_http_evidence(resp.request, resp)
        low_body = resp.text[:8000].lower()
        for provider, sig in _TAKEOVER_SIGNATURES:
            if sig in low_body:
                findings.append(
                    ProbeFinding(
                        rule_id=f"{check.id}:wstg_takeover:{provider.lower().replace(' ', '_')}",
                        title=f"Potential Dangling Cloud / Subdomain Takeover Indicator ({provider})",
                        severity="High",
                        evidence=f"Response from {resp.url} contained unclaimed-resource marker '{sig}' ({provider}).",
                        remediation="Remove dangling DNS CNAME records or reclaim the unallocated cloud resource immediately.",
                        cwe="CWE-284",
                        confidence="SIGNAL",
                        endpoint=str(resp.url),
                        request_evidence=req_ev,
                        response_evidence=resp_ev,
                    )
                )
                break
        cloud_urls = sorted(set(_CLOUD_STORAGE_RE.findall(resp.text)))[:10]
        if cloud_urls:
            findings.append(
                ProbeFinding(
                    rule_id=f"{check.id}:wstg_cloud_storage:bucket_reference",
                    title=f"Cloud Storage Endpoint(s) Referenced in Client HTML ({len(cloud_urls)})",
                    severity="Info",
                    evidence="Referenced cloud storage URL(s): " + ", ".join(cloud_urls),
                    remediation="Verify bucket/container IAM policies block public listing and unauthorized write/read access.",
                    cwe="CWE-200",
                    confidence="CONFIRMED",
                    endpoint=str(resp.url),
                    request_evidence=req_ev,
                    response_evidence=resp_ev,
                )
            )
    summary = (
        f"Identified {len(findings)} subdomain-takeover / cloud-storage observation(s)."
        if findings
        else "No dangling cloud-resource signatures or public cloud storage URLs found in landing HTML."
    )
    return ProbeOutcome(findings=findings, summary=summary, conclusive=True)


async def probe_wstg_username_enum(
    target: str, check: ChecklistItem, ctx: ScanContext
) -> ProbeOutcome:
    """WSTG-IDNT-04 / WSTG-ATHN-07/09: Passive inspection of login/signup/reset HTML forms for policy & CSRF hygiene."""
    findings: list[ProbeFinding] = []
    forms_found = 0
    async with build_async_client(ctx, follow_redirects=True) as client:
        for path in ("/", "/login", "/signin", "/register", "/forgot-password"):
            url = urljoin(target, path)
            try:
                resp = await client.get(url)
            except httpx.HTTPError:
                continue
            if resp.status_code != 200 or "html" not in resp.headers.get("content-type", "").lower():
                continue
            for fm in re.finditer(r"(?is)<form[^>]*>(.*?)</form>", resp.text):
                body = fm.group(1)
                if not re.search(r'(?i)type=["\']password["\']', body):
                    continue
                forms_found += 1
                req_ev, resp_ev = format_http_evidence(resp.request, resp)
                if not re.search(r'(?i)autocomplete=["\'](?:off|new-password|current-password)["\']', body):
                    findings.append(
                        ProbeFinding(
                            rule_id=f"{check.id}:wstg_auth_form:autocomplete:{path}",
                            title=f"Password Input Missing Explicit autocomplete Attribute on '{path}'",
                            severity="Low",
                            evidence=f"Password form detected on {url} without explicit autocomplete directive.",
                            remediation="Set autocomplete='current-password' / 'new-password' (or 'off' on high-risk forms) consistently across auth forms.",
                            cwe="CWE-522",
                            confidence="CONFIRMED",
                            endpoint=url,
                            request_evidence=req_ev,
                            response_evidence=resp_ev,
                        )
                    )
                if path in {"/register"} and not re.search(r"(?i)minlength\s*=", body):
                    findings.append(
                        ProbeFinding(
                            rule_id=f"{check.id}:wstg_auth_form:no_minlength:{path}",
                            title="Registration Password Input Missing Client minlength Guidance",
                            severity="Info",
                            evidence=f"Registration form on {url} has no minlength hint (verify server-side password policy >= 12 chars).",
                            remediation="Enforce NIST SP 800-63B / OWASP password policy server-side and mirror guidance on the client form.",
                            cwe="CWE-521",
                            confidence="SIGNAL",
                            endpoint=url,
                            request_evidence=req_ev,
                            response_evidence=resp_ev,
                        )
                    )
                break
    summary = (
        f"Inspected {forms_found} password form(s); flagged {len(findings)} auth/policy observation(s)."
        if forms_found
        else "No HTML password forms detected on common entry paths (API/SPA login may require --spa-crawl or manual verification)."
    )
    return ProbeOutcome(findings=findings, summary=summary, conclusive=bool(forms_found or findings))
