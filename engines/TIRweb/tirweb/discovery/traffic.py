"""HAR traffic ingestion, JavaScript bundle API extraction, and consolidated API inventory builder."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlparse

import httpx

from ..models import ApiEndpoint, ApiInventory, ApiParameter
from ..probes import ScanContext, build_async_client
from .graphql_schema import parse_graphql_sdl, parse_introspection_payload
from .openapi import ingest_openapi
from .proto import load_proto_file

_JS_API_ROUTE_RE = re.compile(
    r"""["'`](\/(?:api|v\d+|graphql|rest|auth|oauth|admin|users?|orders?|accounts?)[A-Za-z0-9_\-./{}]*)["'`]"""
)
_JS_FETCH_RE = re.compile(
    r"""(?:fetch|axios\.(?:get|post|put|patch|delete))\(\s*["'`]([^"'`\s?#]+)["'`]"""
)
_VERSION_RE = re.compile(r"/(v\d+(?:\.\d+)?)/", re.IGNORECASE)

COMMON_SPEC_PATHS = (
    "/openapi.json",
    "/openapi.yaml",
    "/swagger.json",
    "/v2/api-docs",
    "/v3/api-docs",
    "/api/openapi.json",
)


def extract_endpoints_from_js(js_text: str) -> list[str]:
    """Extract candidate API endpoint paths from client-side JavaScript bundles."""
    found: set[str] = set()
    for pat in (_JS_API_ROUTE_RE, _JS_FETCH_RE):
        for match in pat.findall(js_text):
            cleaned = match.strip()
            if cleaned.startswith("/") and not cleaned.endswith((".js", ".css", ".png", ".svg", ".ico")):
                found.add(cleaned)
    return sorted(found)


def parse_har_file(har_path: Path, target_origin: str | None = None) -> list[ApiEndpoint]:
    """Parse an HTTP Archive (.har) file into normalized ApiEndpoint records."""
    raw = json.loads(har_path.read_text(encoding="utf-8"))
    entries = ((raw.get("log") or {}).get("entries")) or []
    endpoints: list[ApiEndpoint] = []

    expected_netloc = urlparse(target_origin).netloc.lower() if target_origin else None

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request") or {}
        url = str(req.get("url") or "")
        if not url:
            continue
        parsed = urlparse(url)
        if expected_netloc and parsed.netloc.lower() != expected_netloc:
            continue

        method = str(req.get("method") or "GET").upper()
        path = parsed.path or "/"
        params: list[ApiParameter] = [
            ApiParameter(name=k, location="query", required=False, example=v)
            for k, v in parse_qsl(parsed.query)
        ]

        req_headers = {
            str(h.get("name", "")).lower(): str(h.get("value", ""))
            for h in (req.get("headers") or [])
            if isinstance(h, dict)
        }
        has_auth = any(h in req_headers for h in ("authorization", "cookie", "x-api-key"))

        body_fields: dict[str, str] = {}
        post_data = req.get("postData") or {}
        if isinstance(post_data, dict) and isinstance(post_data.get("text"), str):
            text_body = post_data["text"].strip()
            if text_body.startswith("{"):
                try:
                    parsed_body = json.loads(text_body)
                    if isinstance(parsed_body, dict):
                        for bk, bv in parsed_body.items():
                            body_fields[str(bk)] = type(bv).__name__
                except ValueError:
                    pass

        resp = entry.get("response") or {}
        resp_ctypes: list[str] = []
        resp_fields: list[str] = []
        content = resp.get("content") or {}
        if isinstance(content, dict):
            if content.get("mimeType"):
                resp_ctypes.append(str(content["mimeType"]))
            if isinstance(content.get("text"), str) and content["text"].strip().startswith("{"):
                try:
                    parsed_resp = json.loads(content["text"])
                    if isinstance(parsed_resp, dict):
                        resp_fields.extend(str(k) for k in parsed_resp)
                except ValueError:
                    pass

        ver_m = _VERSION_RE.search(path)
        protocol = "graphql" if "graphql" in path.lower() else ("websocket" if url.startswith(("ws://", "wss://")) else "rest")
        endpoints.append(
            ApiEndpoint(
                path=path,
                method=method,
                protocol=protocol,  # type: ignore[arg-type]
                version=ver_m.group(1) if ver_m else None,
                auth_required=has_auth,
                parameters=params,
                request_body_fields=body_fields,
                response_fields=resp_fields,
                response_content_types=resp_ctypes,
                sources=[f"har:{har_path.name}"],
            )
        )

    return endpoints


async def build_consolidated_inventory(
    target: str,
    ctx: ScanContext,
    *,
    probe_common_specs: bool = True,
) -> ApiInventory:
    """
    Build a deduplicated ApiInventory from OpenAPI specs, GraphQL SDL/introspection,
    HAR traffic files, JS bundle route extraction, and manual endpoints.
    """
    inventory = ApiInventory(target=target)

    # 1. Explicit OpenAPI / Swagger specs
    for spec_src in ctx.spec_sources:
        try:
            eps, schemes, issues, _ = await ingest_openapi(spec_src, target=target, ctx=ctx)
            inventory.security_schemes.update(schemes)
            inventory.spec_issues.extend(issues)
            inventory.merge_endpoints(eps)
        except Exception as exc:  # noqa: BLE001 — record spec load errors cleanly in inventory
            from ..models import SpecValidationIssue

            inventory.spec_issues.append(
                SpecValidationIssue(
                    severity="High",
                    code="SPEC_LOAD_FAILED",
                    message=f"Failed to ingest OpenAPI spec '{spec_src}': {exc}",
                    location=spec_src,
                )
            )

    # 2. Explicit GraphQL SDL or JSON introspection files
    for gql_src in ctx.graphql_schemas:
        try:
            content = Path(gql_src).read_text(encoding="utf-8")
            if content.lstrip().startswith("{"):
                eps, meta, issues = parse_introspection_payload(json.loads(content))
            else:
                eps, meta, issues = parse_graphql_sdl(content)
            if meta:
                inventory.graphql_schemas.append(meta)
            inventory.spec_issues.extend(issues)
            inventory.merge_endpoints(eps)
        except Exception as exc:  # noqa: BLE001
            from ..models import SpecValidationIssue

            inventory.spec_issues.append(
                SpecValidationIssue(
                    severity="Medium",
                    code="GRAPHQL_SCHEMA_LOAD_FAILED",
                    message=f"Failed to load GraphQL schema '{gql_src}': {exc}",
                    location=gql_src,
                )
            )

    # 3. HAR files
    for har_src in ctx.har_files:
        try:
            har_eps = parse_har_file(Path(har_src), target_origin=target)
            inventory.merge_endpoints(har_eps)
        except Exception as exc:  # noqa: BLE001
            from ..models import SpecValidationIssue

            inventory.spec_issues.append(
                SpecValidationIssue(
                    severity="Low",
                    code="HAR_PARSE_FAILED",
                    message=f"Failed to parse HAR file '{har_src}': {exc}",
                    location=har_src,
                )
            )

    # 3b. Protocol Buffers (.proto) definitions for gRPC
    for proto_src in ctx.proto_files:
        try:
            proto_eps, _, proto_issues = load_proto_file(Path(proto_src))
            inventory.spec_issues.extend(proto_issues)
            inventory.merge_endpoints(proto_eps)
        except Exception as exc:  # noqa: BLE001
            inventory.spec_issues.append(
                SpecValidationIssue(
                    severity="Medium",
                    code="PROTO_LOAD_FAILED",
                    message=f"Failed to parse .proto file '{proto_src}': {exc}",
                    location=proto_src,
                )
            )

    # 4. Landing page JS bundle extraction & optional OpenAPI auto-discovery
    origin_netloc = urlparse(target).netloc
    try:
        async with build_async_client(ctx, follow_redirects=True) as client:
            landing = await client.get(target)
            if landing.status_code == 200:
                js_paths = re.findall(r'src=["\']([^"\']+\.js)["\']', landing.text)[:8]
                for js_rel in js_paths:
                    js_url = urljoin(str(landing.url), js_rel)
                    if urlparse(js_url).netloc != origin_netloc:
                        continue
                    try:
                        js_resp = await client.get(js_url)
                        if js_resp.status_code == 200:
                            routes = extract_endpoints_from_js(js_resp.text)
                            inventory.merge_endpoints(
                                [
                                    ApiEndpoint(
                                        path=r,
                                        method="GET",
                                        protocol="graphql" if "graphql" in r.lower() else "rest",
                                        sources=[f"js:{js_rel}"],
                                    )
                                    for r in routes
                                ]
                            )
                    except httpx.HTTPError:
                        continue

            if probe_common_specs and not ctx.spec_sources:
                for spec_path in COMMON_SPEC_PATHS:
                    spec_url = urljoin(target, spec_path)
                    try:
                        resp = await client.get(spec_url)
                        if resp.status_code == 200 and ("openapi" in resp.text[:400].lower() or "swagger" in resp.text[:400].lower()):
                            from .openapi import parse_openapi_spec

                            parsed_spec: Any = json.loads(resp.text) if resp.text.lstrip().startswith("{") else None
                            if isinstance(parsed_spec, dict) and "paths" in parsed_spec:
                                eps, schemes, issues, _ = parse_openapi_spec(
                                    parsed_spec, target=target, source_label=f"discovered:{spec_path}"
                                )
                                inventory.security_schemes.update(schemes)
                                inventory.spec_issues.extend(issues)
                                inventory.merge_endpoints(eps)
                                break
                    except (httpx.HTTPError, ValueError):
                        continue
    except (httpx.HTTPError, RuntimeError):
        pass

    # 5. Merge manually specified / Phase-0 discovered probe_endpoints
    manual_eps: list[ApiEndpoint] = []
    for raw_ep in ctx.probe_endpoints or []:
        parsed_ep = urlparse(raw_ep)
        ep_path = parsed_ep.path or raw_ep
        if not ep_path.startswith("/"):
            ep_path = "/" + ep_path
        ver_m = _VERSION_RE.search(ep_path)
        manual_eps.append(
            ApiEndpoint(
                path=ep_path,
                method="GET",
                protocol="graphql" if "graphql" in ep_path.lower() else "rest",
                version=ver_m.group(1) if ver_m else None,
                sources=["manual_or_crawl"],
            )
        )
    inventory.merge_endpoints(manual_eps)
    return inventory
