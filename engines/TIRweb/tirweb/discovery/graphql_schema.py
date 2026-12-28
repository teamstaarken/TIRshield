"""GraphQL introspection JSON and static SDL (.graphql/.gql) schema ingestion."""

from __future__ import annotations

import re
from typing import Any

from ..models import ApiEndpoint, ApiParameter, SpecValidationIssue

SENSITIVE_FIELD_NAMES = {
    "password",
    "passwordhash",
    "passwd",
    "secret",
    "token",
    "refreshtoken",
    "apikey",
    "ssn",
    "aadhaar",
    "pan",
    "creditcard",
    "cvv",
    "privatekey",
}

_SDL_TYPE_RE = re.compile(r"(?:type|input)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:implements\s+[^{]+)?\{([^}]*)\}", re.DOTALL)
_SDL_FIELD_RE = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(([^)]*)\))?\s*:\s*([^\s@#]+)(.*)$"
)


def _unwrap_type_name(type_ref: dict[str, Any] | None) -> str:
    cur = type_ref
    while isinstance(cur, dict):
        if cur.get("name"):
            return str(cur["name"])
        cur = cur.get("ofType")
    return "Unknown"


def parse_introspection_payload(
    payload: dict[str, Any],
    endpoint: str = "/graphql",
) -> tuple[list[ApiEndpoint], dict[str, Any], list[SpecValidationIssue]]:
    """Parse a GraphQL __schema introspection response into endpoints, metadata, and validation issues."""
    data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
    schema = data.get("__schema") if isinstance(data, dict) else None
    if not isinstance(schema, dict):
        return [], {}, [
            SpecValidationIssue(
                severity="Medium",
                code="GRAPHQL_INVALID_INTROSPECTION",
                message="Payload does not contain a valid '__schema' introspection object.",
                location=endpoint,
            )
        ]

    query_type = (schema.get("queryType") or {}).get("name") or "Query"
    mutation_type = (schema.get("mutationType") or {}).get("name") or "Mutation"
    sub_type = (schema.get("subscriptionType") or {}).get("name") or "Subscription"

    types_by_name: dict[str, dict[str, Any]] = {}
    for t in schema.get("types") or []:
        if isinstance(t, dict) and t.get("name") and not str(t["name"]).startswith("__"):
            types_by_name[str(t["name"])] = t

    endpoints: list[ApiEndpoint] = []
    issues: list[SpecValidationIssue] = []
    queries: list[str] = []
    mutations: list[str] = []
    deprecated_fields: list[str] = []
    sensitive_fields: list[str] = []

    for type_name, t_obj in types_by_name.items():
        for fld in t_obj.get("fields") or []:
            if not isinstance(fld, dict):
                continue
            fname = str(fld.get("name", ""))
            if not fname:
                continue
            if fld.get("isDeprecated"):
                deprecated_fields.append(f"{type_name}.{fname}")
            if fname.lower() in SENSITIVE_FIELD_NAMES:
                sensitive_fields.append(f"{type_name}.{fname}")

            if type_name in {query_type, mutation_type, sub_type}:
                op_kind = "query" if type_name == query_type else ("mutation" if type_name == mutation_type else "subscription")
                if op_kind == "query":
                    queries.append(fname)
                elif op_kind == "mutation":
                    mutations.append(fname)

                params: list[ApiParameter] = []
                for arg in fld.get("args") or []:
                    if isinstance(arg, dict) and arg.get("name"):
                        params.append(
                            ApiParameter(
                                name=str(arg["name"]),
                                location="body",
                                required=(arg.get("type") or {}).get("kind") == "NON_NULL",
                                schema_type=_unwrap_type_name(arg.get("type")),
                            )
                        )
                endpoints.append(
                    ApiEndpoint(
                        path=f"{endpoint}#{op_kind}:{fname}",
                        method="POST",
                        protocol="graphql",
                        summary=f"GraphQL {op_kind} {fname}",
                        deprecated=bool(fld.get("isDeprecated", False)),
                        parameters=params,
                        sources=["graphql:introspection"],
                        risk_indicators=["mutation"] if op_kind == "mutation" else [],
                    )
                )

    if sensitive_fields:
        issues.append(
            SpecValidationIssue(
                severity="Medium",
                code="GRAPHQL_SENSITIVE_SCHEMA_FIELDS",
                message=f"Schema exposes sensitive-looking fields: {', '.join(sensitive_fields[:10])}.",
                location=endpoint,
            )
        )
    if deprecated_fields:
        issues.append(
            SpecValidationIssue(
                severity="Info",
                code="GRAPHQL_DEPRECATED_FIELDS",
                message=f"Schema contains {len(deprecated_fields)} deprecated field(s): {', '.join(deprecated_fields[:8])}.",
                location=endpoint,
            )
        )

    summary_meta: dict[str, Any] = {
        "endpoint": endpoint,
        "source": "introspection",
        "types_count": len(types_by_name),
        "queries": queries,
        "mutations": mutations,
        "deprecated_fields": deprecated_fields,
        "sensitive_fields": sensitive_fields,
        "types": {
            tname: [f.get("name") for f in (tobj.get("fields") or []) if isinstance(f, dict)]
            for tname, tobj in types_by_name.items()
        },
    }
    return endpoints, summary_meta, issues


def parse_graphql_sdl(
    sdl_text: str,
    endpoint: str = "/graphql",
) -> tuple[list[ApiEndpoint], dict[str, Any], list[SpecValidationIssue]]:
    """Parse a static GraphQL SDL (.graphql/.gql) schema when introspection is disabled."""
    endpoints: list[ApiEndpoint] = []
    issues: list[SpecValidationIssue] = []
    queries: list[str] = []
    mutations: list[str] = []
    deprecated_fields: list[str] = []
    sensitive_fields: list[str] = []
    types_map: dict[str, list[str]] = {}

    for type_name, body in _SDL_TYPE_RE.findall(sdl_text):
        field_names: list[str] = []
        for raw_line in body.splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            m = _SDL_FIELD_RE.match(line)
            if not m:
                continue
            fname, args_raw, _ret_type, trailing = m.groups()
            field_names.append(fname)
            is_dep = "@deprecated" in trailing
            if is_dep:
                deprecated_fields.append(f"{type_name}.{fname}")
            if fname.lower() in SENSITIVE_FIELD_NAMES:
                sensitive_fields.append(f"{type_name}.{fname}")

            if type_name in {"Query", "Mutation", "Subscription"}:
                op_kind = type_name.lower()
                if op_kind == "query":
                    queries.append(fname)
                elif op_kind == "mutation":
                    mutations.append(fname)

                params: list[ApiParameter] = []
                if args_raw:
                    for arg_part in args_raw.split(","):
                        if ":" in arg_part:
                            aname, atype = arg_part.split(":", 1)
                            params.append(
                                ApiParameter(
                                    name=aname.strip(),
                                    location="body",
                                    required=atype.strip().endswith("!"),
                                    schema_type=atype.strip().rstrip("![]"),
                                )
                            )
                endpoints.append(
                    ApiEndpoint(
                        path=f"{endpoint}#{op_kind}:{fname}",
                        method="POST",
                        protocol="graphql",
                        summary=f"GraphQL {op_kind} {fname}",
                        deprecated=is_dep,
                        parameters=params,
                        sources=["graphql:sdl"],
                        risk_indicators=["mutation"] if op_kind == "mutation" else [],
                    )
                )
        types_map[type_name] = field_names

    if not types_map:
        issues.append(
            SpecValidationIssue(
                severity="Medium",
                code="GRAPHQL_EMPTY_SDL",
                message="No GraphQL types or operations could be parsed from SDL input.",
                location=endpoint,
            )
        )
    if sensitive_fields:
        issues.append(
            SpecValidationIssue(
                severity="Medium",
                code="GRAPHQL_SENSITIVE_SCHEMA_FIELDS",
                message=f"SDL exposes sensitive-looking fields: {', '.join(sensitive_fields[:10])}.",
                location=endpoint,
            )
        )

    meta: dict[str, Any] = {
        "endpoint": endpoint,
        "source": "sdl",
        "types_count": len(types_map),
        "queries": queries,
        "mutations": mutations,
        "deprecated_fields": deprecated_fields,
        "sensitive_fields": sensitive_fields,
        "types": types_map,
    }
    return endpoints, meta, issues
