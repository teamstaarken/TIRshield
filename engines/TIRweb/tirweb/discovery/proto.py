"""Protocol Buffers (.proto) specification parser for gRPC service and message enumeration."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..models import ApiEndpoint, ApiParameter, SpecValidationIssue

_PACKAGE_RE = re.compile(r"^\s*package\s+([A-Za-z0-9_.]+)\s*;", re.MULTILINE)
_SYNTAX_RE = re.compile(r'^\s*syntax\s*=\s*["\']([^"\']+)["\']\s*;', re.MULTILINE)
_SERVICE_RE = re.compile(r"service\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{([^}]*)\}", re.DOTALL)
_RPC_RE = re.compile(
    r"rpc\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*(stream\s+)?([A-Za-z0-9_.]+)\s*\)\s*"
    r"returns\s*\(\s*(stream\s+)?([A-Za-z0-9_.]+)\s*\)"
)
_MESSAGE_RE = re.compile(r"message\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{([^}]*)\}", re.DOTALL)
_FIELD_RE = re.compile(r"^\s*(?:repeated\s+|optional\s+)?([A-Za-z0-9_.]+)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\d+")

_SENSITIVE_RPC_HINTS = ("admin", "delete", "reset", "internal", "debug", "token", "secret")


def parse_proto_text(
    proto_text: str,
    source_name: str = "service.proto",
) -> tuple[list[ApiEndpoint], dict[str, Any], list[SpecValidationIssue]]:
    """Parse a .proto file into normalized gRPC ApiEndpoint records and validation issues."""
    issues: list[SpecValidationIssue] = []
    endpoints: list[ApiEndpoint] = []

    syntax_m = _SYNTAX_RE.search(proto_text)
    syntax = syntax_m.group(1) if syntax_m else "proto2"
    pkg_m = _PACKAGE_RE.search(proto_text)
    package_name = pkg_m.group(1) if pkg_m else ""

    messages: dict[str, dict[str, str]] = {}
    for msg_name, msg_body in _MESSAGE_RE.findall(proto_text):
        fields: dict[str, str] = {}
        for line in msg_body.splitlines():
            clean = line.split("//", 1)[0].strip()
            if not clean or clean.startswith(("reserved", "option", "oneof")):
                continue
            fm = _FIELD_RE.match(clean)
            if fm:
                ftype, fname = fm.groups()
                fields[fname] = ftype
        messages[msg_name] = fields

    services: list[dict[str, Any]] = []
    for svc_name, svc_body in _SERVICE_RE.findall(proto_text):
        fq_service = f"{package_name}.{svc_name}" if package_name else svc_name
        methods: list[dict[str, Any]] = []
        for rpc_name, req_stream, req_type, resp_stream, resp_type in _RPC_RE.findall(svc_body):
            is_req_stream = bool(req_stream)
            is_resp_stream = bool(resp_stream)
            if is_req_stream and is_resp_stream:
                rpc_mode = "BIDI_STREAM"
            elif is_req_stream:
                rpc_mode = "CLIENT_STREAM"
            elif is_resp_stream:
                rpc_mode = "SERVER_STREAM"
            else:
                rpc_mode = "UNARY"

            req_short = req_type.rsplit(".", 1)[-1]
            req_fields = messages.get(req_short, {})
            resp_short = resp_type.rsplit(".", 1)[-1]
            resp_fields = list(messages.get(resp_short, {}).keys())

            params = [
                ApiParameter(name=fname, location="body", required=True, schema_type=ftype)
                for fname, ftype in req_fields.items()
            ]
            path = f"/{fq_service}/{rpc_name}"
            risk_flags: list[str] = []
            if any(h in rpc_name.lower() for h in _SENSITIVE_RPC_HINTS):
                risk_flags.append("privileged-rpc-name")
            if is_req_stream or is_resp_stream:
                risk_flags.append("streaming-rpc")

            endpoints.append(
                ApiEndpoint(
                    path=path,
                    method=rpc_mode,
                    protocol="grpc",
                    summary=f"gRPC {rpc_mode} {fq_service}.{rpc_name}({req_type}) -> {resp_type}",
                    parameters=params,
                    request_body_fields=req_fields,
                    response_fields=resp_fields,
                    sources=[f"proto:{source_name}"],
                    risk_indicators=risk_flags,
                )
            )
            methods.append(
                {
                    "name": rpc_name,
                    "mode": rpc_mode,
                    "request_type": req_type,
                    "response_type": resp_type,
                }
            )
        services.append({"service": fq_service, "methods": methods})

    if not services:
        issues.append(
            SpecValidationIssue(
                severity="Medium",
                code="PROTO_NO_SERVICES",
                message=f"No gRPC 'service' blocks found in '{source_name}'.",
                location=source_name,
            )
        )

    meta = {
        "source": source_name,
        "syntax": syntax,
        "package": package_name,
        "services": services,
        "messages": messages,
    }
    return endpoints, meta, issues


def load_proto_file(path: Path) -> tuple[list[ApiEndpoint], dict[str, Any], list[SpecValidationIssue]]:
    """Read and parse a local .proto file."""
    return parse_proto_text(path.read_text(encoding="utf-8"), source_name=path.name)
