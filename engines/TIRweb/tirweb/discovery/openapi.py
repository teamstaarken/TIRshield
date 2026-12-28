"""OpenAPI 2.0 (Swagger), 3.0, and 3.1 specification ingestion and structural validation."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

from ..models import ApiEndpoint, ApiParameter, AuthContext, SpecValidationIssue
from ..probes import ScanContext, build_async_client

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}
_PATH_PARAM_RE = re.compile(r"\{([^}]+)\}")
_NORMALIZE_PARAM_RE = re.compile(r"\{[^}]+\}")
_VERSION_RE = re.compile(r"/(v\d+(?:\.\d+)?)/", re.IGNORECASE)


def _resolve_ref(doc: dict[str, Any], obj: Any, depth: int = 0) -> Any:
    """Resolve local JSON Pointer ($ref) references safely with bounded recursion."""
    if depth > 8 or not isinstance(obj, dict):
        return obj
    ref = obj.get("$ref")
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return obj

    current: Any = doc
    for part in ref[2:].split("/"):
        unescaped = part.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict) and unescaped in current:
            current = current[unescaped]
        else:
            return obj
    if isinstance(current, dict) and "$ref" in current:
        return _resolve_ref(doc, current, depth + 1)
    return current


def _extract_schema_fields(
    doc: dict[str, Any], schema: dict[str, Any] | None, prefix: str = "", depth: int = 0
) -> tuple[dict[str, str], list[str]]:
    """Extract flattened property types and required field names from a JSON Schema object."""
    if not schema or depth > 4:
        return {}, []
    resolved = _resolve_ref(doc, schema)
    if not isinstance(resolved, dict):
        return {}, []

    fields: dict[str, str] = {}
    required: list[str] = [str(r) for r in (resolved.get("required") or [])]

    for sub_key in ("allOf", "oneOf", "anyOf"):
        variants = resolved.get(sub_key)
        if isinstance(variants, list):
            for variant in variants:
                sub_fields, sub_req = _extract_schema_fields(doc, variant, prefix=prefix, depth=depth + 1)
                fields.update(sub_fields)
                required.extend(sub_req)

    props = resolved.get("properties")
    if isinstance(props, dict):
        for prop_name, prop_schema in props.items():
            prop_res = _resolve_ref(doc, prop_schema, depth + 1)
            full_name = f"{prefix}.{prop_name}" if prefix else str(prop_name)
            prop_type = str(prop_res.get("type", "object" if "properties" in prop_res else "string"))
            fields[full_name] = prop_type
            if prop_type == "object" and isinstance(prop_res.get("properties"), dict):
                nested, nested_req = _extract_schema_fields(doc, prop_res, prefix=full_name, depth=depth + 1)
                fields.update(nested)
                required.extend(f"{full_name}.{nr}" for nr in nested_req)

    return fields, list(dict.fromkeys(required))


async def load_openapi_spec(source: str, ctx: ScanContext | None = None) -> dict[str, Any]:
    """Load an OpenAPI/Swagger JSON or YAML specification from a local file or remote URL."""
    if source.startswith(("http://", "https://")):
        scan_ctx = ctx or ScanContext(primary_auth=AuthContext())
        async with build_async_client(scan_ctx, follow_redirects=True) as client:
            resp = await client.get(source)
            resp.raise_for_status()
            raw_text = resp.text
    else:
        raw_text = Path(source).read_text(encoding="utf-8")

    stripped = raw_text.lstrip()
    if stripped.startswith("{"):
        loaded = json.loads(raw_text)
    else:
        loaded = yaml.safe_load(raw_text)

    if not isinstance(loaded, dict):
        raise TypeError(f"OpenAPI specification at '{source}' did not parse to a mapping object.")
    return loaded


def parse_openapi_spec(
    spec: dict[str, Any],
    target: str = "",
    source_label: str = "openapi",
) -> tuple[list[ApiEndpoint], dict[str, dict[str, Any]], list[SpecValidationIssue], list[str]]:
    """
    Parse OpenAPI 2.0 / 3.0 / 3.1 specifications into normalized ApiEndpoint objects
    and perform pre-assessment validation checks.
    """
    issues: list[SpecValidationIssue] = []
    endpoints: list[ApiEndpoint] = []

    is_oas3 = isinstance(spec.get("openapi"), str)
    is_swagger2 = spec.get("swagger") == "2.0"
    if not is_oas3 and not is_swagger2:
        issues.append(
            SpecValidationIssue(
                severity="High",
                code="SPEC_MISSING_VERSION",
                message="Specification omits 'openapi' (3.x) or 'swagger: 2.0' version declaration.",
                location="root",
            )
        )

    raw_info = spec.get("info")
    info: dict[str, Any] = raw_info if isinstance(raw_info, dict) else {}
    api_version = str(info.get("version")) if info.get("version") is not None else None

    server_urls: list[str] = []
    base_path = ""
    if is_oas3:
        for srv in spec.get("servers") or []:
            if isinstance(srv, dict) and isinstance(srv.get("url"), str):
                server_urls.append(srv["url"])
                if srv["url"].startswith("http://") and "localhost" not in srv["url"] and "127.0.0.1" not in srv["url"]:
                    issues.append(
                        SpecValidationIssue(
                            severity="Medium",
                            code="SPEC_CLEARTEXT_SERVER",
                            message=f"Server URL uses cleartext HTTP: '{srv['url']}'.",
                            location="servers",
                        )
                    )
                parsed_srv = urlparse(srv["url"])
                if parsed_srv.path and parsed_srv.path != "/" and not base_path:
                    base_path = parsed_srv.path.rstrip("/")
    elif is_swagger2:
        host = spec.get("host", "")
        raw_base = spec.get("basePath", "")
        base_path = "" if raw_base == "/" else str(raw_base).rstrip("/")
        schemes = spec.get("schemes") or ["https"]
        for sch in schemes:
            if host:
                server_urls.append(f"{sch}://{host}{base_path}")
            if sch == "http" and "localhost" not in str(host):
                issues.append(
                    SpecValidationIssue(
                        severity="Medium",
                        code="SPEC_CLEARTEXT_SCHEME",
                        message="Swagger specification declares cleartext 'http' scheme.",
                        location="schemes",
                    )
                )

    raw_schemes: dict[str, Any] = {}
    if is_oas3:
        components = spec.get("components")
        if isinstance(components, dict):
            raw_schemes = components.get("securitySchemes") or {}
    elif is_swagger2:
        raw_schemes = spec.get("securityDefinitions") or {}

    security_schemes: dict[str, dict[str, Any]] = {
        str(k): dict(v) for k, v in raw_schemes.items() if isinstance(v, dict)
    }

    global_security = spec.get("security")
    if not security_schemes and not global_security:
        issues.append(
            SpecValidationIssue(
                severity="Medium",
                code="SPEC_NO_SECURITY_SCHEMES",
                message="Specification defines no global securitySchemes / securityDefinitions.",
                location="components.securitySchemes",
            )
        )

    paths = spec.get("paths")
    if not isinstance(paths, dict) or not paths:
        issues.append(
            SpecValidationIssue(
                severity="High",
                code="SPEC_NO_PATHS",
                message="Specification contains no 'paths' definitions.",
                location="paths",
            )
        )
        return endpoints, security_schemes, issues, server_urls

    normalized_seen: dict[tuple[str, str], str] = {}

    for raw_path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        resolved_path_item = _resolve_ref(spec, path_item)
        path_str = f"{base_path}/{str(raw_path).lstrip('/')}" if base_path and not str(raw_path).startswith(base_path) else str(raw_path)
        if not path_str.startswith("/"):
            path_str = "/" + path_str

        path_level_params = resolved_path_item.get("parameters") or []
        declared_path_vars = set(_PATH_PARAM_RE.findall(path_str))

        for method_key, operation in resolved_path_item.items():
            method_lower = str(method_key).lower()
            if method_lower not in HTTP_METHODS or not isinstance(operation, dict):
                continue

            norm_shape = _NORMALIZE_PARAM_RE.sub("{}", path_str)
            dup_key = (method_lower.upper(), norm_shape)
            if dup_key in normalized_seen and normalized_seen[dup_key] != path_str:
                issues.append(
                    SpecValidationIssue(
                        severity="Low",
                        code="SPEC_DUPLICATE_PATH",
                        message=f"Duplicate normalized operation {method_lower.upper()} '{path_str}' conflicts with '{normalized_seen[dup_key]}'.",
                        location=f"{method_lower.upper()} {path_str}",
                    )
                )
            normalized_seen[dup_key] = path_str

            deprecated = bool(operation.get("deprecated", False))
            if deprecated:
                issues.append(
                    SpecValidationIssue(
                        severity="Info",
                        code="SPEC_DEPRECATED_OPERATION",
                        message=f"Deprecated operation still exposed in spec: {method_lower.upper()} {path_str}.",
                        location=f"{method_lower.upper()} {path_str}",
                    )
                )

            op_sec = operation.get("security")
            effective_sec = global_security if op_sec is None else op_sec
            scheme_names: list[str] = []
            if isinstance(effective_sec, list):
                for item in effective_sec:
                    if isinstance(item, dict):
                        scheme_names.extend(str(k) for k in item)

            auth_required: bool | None = None
            if op_sec == [] or (op_sec is None and global_security == []):
                auth_required = False
            elif scheme_names:
                auth_required = True
            else:
                auth_required = False
                issues.append(
                    SpecValidationIssue(
                        severity="Low",
                        code="SPEC_UNAUTHENTICATED_OP",
                        message=f"Operation {method_lower.upper()} {path_str} has no authentication requirement defined.",
                        location=f"{method_lower.upper()} {path_str}",
                    )
                )

            params: list[ApiParameter] = []
            body_fields: dict[str, str] = {}
            req_body_fields: list[str] = []
            seen_path_vars: set[str] = set()

            combined_params = list(path_level_params) + list(operation.get("parameters") or [])
            for raw_p in combined_params:
                p = _resolve_ref(spec, raw_p)
                if not isinstance(p, dict) or "name" not in p:
                    continue
                loc = str(p.get("in", "query")).lower()
                p_name = str(p["name"])
                if loc == "path":
                    seen_path_vars.add(p_name)
                if loc == "body" and isinstance(p.get("schema"), dict):
                    b_fields, b_req = _extract_schema_fields(spec, p["schema"])
                    body_fields.update(b_fields)
                    req_body_fields.extend(b_req)
                    continue
                if loc not in {"path", "query", "header", "cookie"}:
                    loc = "body" if loc == "formdata" else "query"

                p_schema = _resolve_ref(spec, p.get("schema")) if isinstance(p.get("schema"), dict) else p
                p_type = str(p_schema.get("type", "string")) if isinstance(p_schema, dict) else "string"
                if "type" not in (p_schema or {}) and "schema" not in p and loc != "body":
                    issues.append(
                        SpecValidationIssue(
                            severity="Low",
                            code="SPEC_INCOMPLETE_PARAM",
                            message=f"Parameter '{p_name}' in {method_lower.upper()} {path_str} omits explicit schema/type.",
                            location=f"{method_lower.upper()} {path_str}",
                        )
                    )
                params.append(
                    ApiParameter(
                        name=p_name,
                        location=loc,  # type: ignore[arg-type]
                        required=bool(p.get("required", loc == "path")),
                        schema_type=p_type,
                        format=p_schema.get("format") if isinstance(p_schema, dict) else None,
                        enum=list(p_schema.get("enum") or []) if isinstance(p_schema, dict) else [],
                        example=p_schema.get("example") if isinstance(p_schema, dict) else None,
                    )
                )

            missing_path_decls = declared_path_vars - seen_path_vars
            for missing_var in sorted(missing_path_decls):
                issues.append(
                    SpecValidationIssue(
                        severity="Low",
                        code="SPEC_UNDECLARED_PATH_PARAM",
                        message=f"Path parameter '{{{missing_var}}}' in {method_lower.upper()} {path_str} is not defined in parameters.",
                        location=f"{method_lower.upper()} {path_str}",
                    )
                )
                params.append(
                    ApiParameter(name=missing_var, location="path", required=True, schema_type="string")
                )

            req_body = _resolve_ref(spec, operation.get("requestBody"))
            if isinstance(req_body, dict):
                content = req_body.get("content") or {}
                if isinstance(content, dict):
                    for media_obj in content.values():
                        if isinstance(media_obj, dict) and isinstance(media_obj.get("schema"), dict):
                            b_fields, b_req = _extract_schema_fields(spec, media_obj["schema"])
                            body_fields.update(b_fields)
                            req_body_fields.extend(b_req)

            resp_fields: list[str] = []
            resp_ctypes: list[str] = []
            responses = operation.get("responses") or {}
            if isinstance(responses, dict):
                for status_code, resp_obj in responses.items():
                    if not str(status_code).startswith("2"):
                        continue
                    r_resolved = _resolve_ref(spec, resp_obj)
                    if not isinstance(r_resolved, dict):
                        continue
                    if is_swagger2 and isinstance(r_resolved.get("schema"), dict):
                        rf, _ = _extract_schema_fields(spec, r_resolved["schema"])
                        resp_fields.extend(rf.keys())
                    r_content = r_resolved.get("content") or {}
                    if isinstance(r_content, dict):
                        for ct, media_obj in r_content.items():
                            if ct not in resp_ctypes:
                                resp_ctypes.append(str(ct))
                            if isinstance(media_obj, dict) and isinstance(media_obj.get("schema"), dict):
                                rf, _ = _extract_schema_fields(spec, media_obj["schema"])
                                resp_fields.extend(rf.keys())

            ver_match = _VERSION_RE.search(path_str)
            ep_version = ver_match.group(1) if ver_match else api_version
            risk_indicators: list[str] = []
            if not auth_required:
                risk_indicators.append("unauthenticated-in-spec")
            if deprecated:
                risk_indicators.append("deprecated")
            if declared_path_vars:
                risk_indicators.append("object-id-parameter")

            endpoints.append(
                ApiEndpoint(
                    path=path_str,
                    method=method_lower.upper(),
                    protocol="rest",
                    summary=str(operation.get("summary") or operation.get("operationId") or ""),
                    version=ep_version,
                    deprecated=deprecated,
                    auth_required=auth_required,
                    security_schemes=list(dict.fromkeys(scheme_names)),
                    parameters=params,
                    request_body_fields=body_fields,
                    required_body_fields=list(dict.fromkeys(req_body_fields)),
                    response_fields=list(dict.fromkeys(resp_fields)),
                    response_content_types=resp_ctypes,
                    sources=[source_label],
                    risk_indicators=risk_indicators,
                )
            )

    return endpoints, security_schemes, issues, server_urls


async def ingest_openapi(
    source: str,
    target: str = "",
    ctx: ScanContext | None = None,
) -> tuple[list[ApiEndpoint], dict[str, dict[str, Any]], list[SpecValidationIssue], list[str]]:
    """Load and parse an OpenAPI/Swagger document from file or URL."""
    spec = await load_openapi_spec(source, ctx=ctx)
    return parse_openapi_spec(spec, target=target, source_label=f"openapi:{source}")
