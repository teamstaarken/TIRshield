"""Schema-Aware API Input Validation & Controlled Fuzzing Engine."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlencode

import httpx

from ..core.evidence import capture_http_exchange
from ..models import (
    ApiEndpoint,
    ApiInventory,
    AssessmentMode,
    ChecklistItem,
    ProbeFinding,
    ProbeOutcome,
)
from ..probes import ScanContext, build_async_client, resolve_endpoint

_DESTRUCTIVE_HINTS = ("delete", "destroy", "drop", "erase", "remove", "payment", "checkout", "transfer", "refund")
_SQL_ERROR_RE = re.compile(
    r"(ORA-\d{4,5}|SQLSyntaxErrorException|PG::SyntaxError|mysql_fetch_|sqlite3\.OperationalError|SQLite3::SQLException|You have an error in your SQL syntax|column_encryption_key_name|column_encryption_key_database_name|Operand type clash)",
    re.IGNORECASE,
)
_STACK_ERR_RE = re.compile(
    r"(Traceback \(most recent call last\):|java\.lang\.[A-Za-z]+Exception|System\.NullReferenceException|a panic was trapped|stack trace was logged)",
    re.IGNORECASE,
)

FUZZ_CASES: list[tuple[str, str, str]] = [
    ("sqli_quote", "'", "SQL syntax / quote probe"),
    ("nosql_ne", '{"$ne": null}', "NoSQL operator injection probe"),
    ("ssti_expr", "{{7*7}}", "Server-Side Template Injection probe"),
    ("ldap_wildcard", "*)(uid=*))(|(uid=*", "LDAP filter injection probe"),
    ("xml_entity", '<!DOCTYPE x [<!ENTITY t "tirweb">]><x>&t;</x>', "XML / XXE entity probe"),
    ("crlf_header", "tirweb\r\nX-Tirweb-Inject: 1", "CRLF / Header injection probe"),
    ("path_traversal", "../../etc/passwd", "Path traversal probe"),
    ("boundary_neg", "-1", "Negative integer boundary probe"),
    ("boundary_len", "A" * 2048, "Oversized string length boundary probe"),
    ("type_mismatch", "tirweb_invalid_type_abc", "Type mismatch probe"),
]


async def _get_inventory(target: str, ctx: ScanContext) -> ApiInventory:
    if ctx.api_inventory is not None:
        return ctx.api_inventory
    from ..discovery.traffic import build_consolidated_inventory

    inv = await build_consolidated_inventory(target, ctx, probe_common_specs=False)
    ctx.api_inventory = inv
    return inv


def _build_fuzz_targets(ep: ApiEndpoint) -> list[tuple[str, str, str, dict[str, str] | dict[str, Any]]]:
    """Generate controlled non-destructive fuzz cases for query/path/body parameters."""
    cases: list[tuple[str, str, str, dict[str, str] | dict[str, Any]]] = []
    query_params = [p for p in ep.parameters if p.location == "query"]

    if ep.method == "GET" and query_params:
        target_param = query_params[0].name
        for case_id, payload, desc in FUZZ_CASES:
            cases.append((case_id, desc, "query", {target_param: payload}))
    elif ep.method in {"POST", "PUT", "PATCH"} and ep.request_body_fields:
        first_field = next(iter(ep.request_body_fields))
        cases.append(("malformed_json", "Malformed JSON body", "raw_json", {"raw": "{malformed_tirweb_json"}))
        cases.append(("content_type_plain", "Content-Type text/plain confusion", "raw_text_plain", {"raw": json_like_preview(first_field)}))
        cases.append(("nosql_body", "NoSQL operator in JSON field", "json", {first_field: {"$ne": None}}))
        cases.append(("sqli_body_quote", "SQL metacharacters in JSON text field", "json", {first_field: "tirweb' OR '1'='1;--"}))
        cases.append(("boundary_null", "Null value in body field", "json", {first_field: None}))
    return cases


def json_like_preview(field_name: str) -> str:
    return f'{{"{field_name}":"tirweb_ct_test"}}'


async def probe_api_input_fuzzing(
    target: str, check: ChecklistItem, ctx: ScanContext
) -> ProbeOutcome:
    """
    Controlled schema-aware API fuzzing: tests type mismatches, boundary values, null/malformed JSON,
    SQL/NoSQL/SSTI/path-traversal indicators without destructive operations.
    """
    if ctx.assessment_mode == AssessmentMode.PASSIVE:
        return ProbeOutcome(
            findings=[],
            summary="SKIPPED_PASSIVE_MODE: Active API fuzzing disabled in passive mode.",
            conclusive=False,
        )

    inv = await _get_inventory(target, ctx)
    rest_eps = [ep for ep in inv.endpoints if ep.protocol == "rest"]
    if not rest_eps:
        return ProbeOutcome(
            findings=[],
            summary="SKIPPED_NO_ENDPOINTS: No REST endpoints discovered for API input fuzzing.",
            conclusive=False,
        )

    findings: list[ProbeFinding] = []
    cases_executed = 0

    async with build_async_client(ctx, follow_redirects=False) as client:
        for ep in rest_eps[:10]:
            if ep.method != "GET" and ctx.assessment_mode != AssessmentMode.COMPREHENSIVE:
                continue
            if any(tok in ep.path.lower() for tok in _DESTRUCTIVE_HINTS):
                continue

            concrete_path = re.sub(r"\{[^}]+\}", "1", ep.path)
            url = resolve_endpoint(target, concrete_path)

            for case_id, desc, kind, data in _build_fuzz_targets(ep):
                cases_executed += 1
                try:
                    if kind == "query":
                        resp = await client.get(f"{url}?{urlencode(data)}")
                    elif kind == "raw_json":
                        resp = await client.request(
                            ep.method,
                            url,
                            content=str(data["raw"]),
                            headers={"Content-Type": "application/json"},
                        )
                    elif kind == "raw_text_plain":
                        resp = await client.request(
                            ep.method,
                            url,
                            content=str(data["raw"]),
                            headers={"Content-Type": "text/plain"},
                        )
                    else:
                        resp = await client.request(ep.method, url, json=data)
                except httpx.HTTPError:
                    continue

                if _SQL_ERROR_RE.search(resp.text):
                    req_ev, resp_ev = capture_http_exchange(resp.request, resp)
                    findings.append(
                        ProbeFinding(
                            rule_id=f"{check.id}:api_fuzz_input:sqli:{case_id}:{concrete_path}",
                            title=f"Database Error / SQL Injection Signal via {desc} on '{concrete_path}'",
                            severity="Critical",
                            evidence=f"{ep.method} {url} ({desc}) triggered database error signature in HTTP {resp.status_code} response.",
                            remediation="Use parameterized queries/ORM bindings and strict schema input validation.",
                            cwe="CWE-89",
                            confidence="CONFIRMED",
                            endpoint=concrete_path,
                            method=ep.method,
                            owasp_api="API8:2023 Security Misconfiguration",
                            request_evidence=req_ev,
                            response_evidence=resp_ev,
                        )
                    )
                elif case_id == "ssti_expr" and "49" in resp.text and "{{7*7}}" not in resp.text:
                    req_ev, resp_ev = capture_http_exchange(resp.request, resp)
                    findings.append(
                        ProbeFinding(
                            rule_id=f"{check.id}:api_fuzz_input:ssti:{concrete_path}",
                            title=f"Server-Side Template Injection Signal on '{concrete_path}'",
                            severity="Critical",
                            evidence=f"{ep.method} {url} evaluated '{{{{7*7}}}}' to '49'.",
                            remediation="Never interpolate user input into server-side templates.",
                            cwe="CWE-1336",
                            confidence="SIGNAL",
                            endpoint=concrete_path,
                            method=ep.method,
                            request_evidence=req_ev,
                            response_evidence=resp_ev,
                        )
                    )
                elif case_id == "path_traversal" and "root:x:0:0:" in resp.text:
                    req_ev, resp_ev = capture_http_exchange(resp.request, resp)
                    findings.append(
                        ProbeFinding(
                            rule_id=f"{check.id}:api_fuzz_input:lfi:{concrete_path}",
                            title=f"Path Traversal Disclosed System File on '{concrete_path}'",
                            severity="Critical",
                            evidence=f"{ep.method} {url} returned '/etc/passwd' signature.",
                            remediation="Canonicalize file paths and enforce strict allowlists.",
                            cwe="CWE-22",
                            confidence="CONFIRMED",
                            endpoint=concrete_path,
                            method=ep.method,
                            request_evidence=req_ev,
                            response_evidence=resp_ev,
                        )
                    )
                elif case_id == "crlf_header" and "x-tirweb-inject" in {k.lower() for k in resp.headers}:
                    req_ev, resp_ev = capture_http_exchange(resp.request, resp)
                    findings.append(
                        ProbeFinding(
                            rule_id=f"{check.id}:api_fuzz_input:crlf:{concrete_path}",
                            title=f"CRLF / HTTP Response Header Injection on '{concrete_path}'",
                            severity="High",
                            evidence=f"{ep.method} {url} reflected injected header 'X-Tirweb-Inject'.",
                            remediation="Strip CR/LF characters before placing user input in HTTP response headers.",
                            cwe="CWE-113",
                            confidence="CONFIRMED",
                            endpoint=concrete_path,
                            method=ep.method,
                            request_evidence=req_ev,
                            response_evidence=resp_ev,
                        )
                    )
                elif case_id == "content_type_plain" and 200 <= resp.status_code < 300:
                    findings.append(
                        ProbeFinding(
                            rule_id=f"{check.id}:api_fuzz_input:content_type:{concrete_path}",
                            title=f"JSON Endpoint Accepted 'text/plain' Content-Type on '{concrete_path}'",
                            severity="Low",
                            evidence=f"{ep.method} {url} accepted text/plain JSON payload with HTTP {resp.status_code}.",
                            remediation="Enforce strict Content-Type: application/json validation and reject unsupported media types with HTTP 415.",
                            cwe="CWE-436",
                            confidence="SIGNAL",
                            finding_type="MISCONFIGURATION",
                            endpoint=concrete_path,
                            method=ep.method,
                        )
                    )
                elif resp.status_code >= 500 or _STACK_ERR_RE.search(resp.text):
                    req_ev, resp_ev = capture_http_exchange(resp.request, resp)
                    findings.append(
                        ProbeFinding(
                            rule_id=f"{check.id}:api_fuzz_input:5xx:{case_id}:{concrete_path}",
                            title=f"Unhandled Server Error / Stack Trace on {desc} ('{concrete_path}')",
                            severity="Medium",
                            evidence=f"{ep.method} {url} ({desc}) returned HTTP {resp.status_code}.",
                            remediation="Enforce strict request schema validation (400/422) and suppress unhandled exceptions/stack traces.",
                            cwe="CWE-20",
                            confidence="SIGNAL",
                            finding_type="MISCONFIGURATION",
                            endpoint=concrete_path,
                            method=ep.method,
                            owasp_api="API8:2023 Security Misconfiguration",
                            request_evidence=req_ev,
                            response_evidence=resp_ev,
                        )
                    )

    if cases_executed == 0:
        return ProbeOutcome(
            findings=[],
            summary="INCONCLUSIVE_FUZZ: No parameterized REST endpoints matched current assessment mode.",
            conclusive=False,
        )

    return ProbeOutcome(
        findings=findings,
        summary=(
            f"API fuzzing executed {cases_executed} case(s); flagged {len(findings)} input validation / error handling issue(s)."
            if findings
            else f"API fuzzing executed {cases_executed} case(s); all inputs handled cleanly without 5xx or injection signals."
        ),
        conclusive=True,
    )
