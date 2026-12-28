"""Comprehensive GraphQL Security Assessment Module (Introspection, Depth, Aliases, Batching, Authz)."""

from __future__ import annotations

from urllib.parse import urljoin

import httpx

from ..core.evidence import capture_http_exchange
from ..discovery.graphql_schema import parse_introspection_payload
from ..models import AssessmentMode, ChecklistItem, ProbeFinding, ProbeOutcome
from ..probes import GRAPHQL_DEFAULT_PATHS, ScanContext, build_async_client

FULL_INTROSPECTION_QUERY = {
    "query": (
        "query TirwebIntrospection {"
        "  __schema {"
        "    queryType { name }"
        "    mutationType { name }"
        "    subscriptionType { name }"
        "    types {"
        "      kind name"
        "      fields(includeDeprecated: true) {"
        "        name isDeprecated"
        "        args { name type { kind name ofType { kind name } } }"
        "      }"
        "    }"
        "  }"
        "}"
    )
}


def _build_nested_query(depth: int) -> str:
    inner = "name"
    for _ in range(depth):
        inner = f"ofType {{ {inner} }}"
    return f"query TirwebDepthCheck {{ __schema {{ types {{ fields {{ type {{ {inner} }} }} }} }} }}"


def _build_alias_query(count: int = 25) -> str:
    aliases = " ".join(f"a{i}: __typename" for i in range(count))
    return f"query TirwebAliasBurst {{ {aliases} }}"


async def probe_api_graphql_deep(
    target: str, check: ChecklistItem, ctx: ScanContext
) -> ProbeOutcome:
    """
    Deep GraphQL assessment: endpoint discovery, full schema introspection/SDL analysis,
    GraphiQL UI exposure, query depth/complexity, alias amplification, array batching,
    field suggestions, and unauthenticated query access.
    """
    candidate_paths: list[str] = list(GRAPHQL_DEFAULT_PATHS)
    if ctx.api_inventory:
        for ep in ctx.api_inventory.endpoints:
            if ep.protocol == "graphql":
                base = ep.path.split("#", 1)[0]
                if base not in candidate_paths:
                    candidate_paths.insert(0, base)
    for ep_str in ctx.probe_endpoints or []:
        if "graphql" in ep_str.lower() and ep_str not in candidate_paths:
            candidate_paths.insert(0, ep_str)

    if ctx.assessment_mode == AssessmentMode.PASSIVE:
        return ProbeOutcome(
            findings=[],
            summary="SKIPPED_PASSIVE_MODE: Active GraphQL endpoint probing skipped in passive mode.",
            conclusive=False,
        )

    findings: list[ProbeFinding] = []
    discovered: list[str] = []

    async with build_async_client(
        ctx,
        follow_redirects=False,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    ) as client:
        for path in candidate_paths:
            gql_url = urljoin(target, path)
            try:
                resp = await client.post(gql_url, json=FULL_INTROSPECTION_QUERY)
            except httpx.HTTPError:
                continue

            if resp.status_code != 200:
                continue
            try:
                body = resp.json()
            except ValueError:
                continue
            if not isinstance(body, dict) or ("data" not in body and "errors" not in body):
                continue

            discovered.append(path)
            data_obj = body.get("data")
            if isinstance(data_obj, dict) and isinstance(data_obj.get("__schema"), dict):
                schema_eps, meta, schema_issues = parse_introspection_payload(body, endpoint=path)
                if ctx.api_inventory is not None:
                    ctx.api_inventory.graphql_schemas.append(meta)
                    ctx.api_inventory.merge_endpoints(schema_eps)

                req_ev, resp_ev = capture_http_exchange(resp.request, resp)
                findings.append(
                    ProbeFinding(
                        rule_id=f"{check.id}:api_graphql_deep:introspection:{path}",
                        title=f"GraphQL Schema Introspection Enabled ({path})",
                        severity="Medium",
                        evidence=(
                            f"POST {gql_url} returned full schema ({meta.get('types_count', 0)} types, "
                            f"{len(meta.get('queries', []))} queries, {len(meta.get('mutations', []))} mutations)."
                        ),
                        remediation="Disable GraphQL introspection in production and enforce schema allowlisting / persisted queries.",
                        cwe="CWE-200",
                        confidence="CONFIRMED",
                        finding_type="MISCONFIGURATION",
                        endpoint=path,
                        method="POST",
                        owasp_api="API8:2023 Security Misconfiguration",
                        request_evidence=req_ev,
                        response_evidence=resp_ev,
                    )
                )
                for issue in schema_issues:
                    if issue.code == "GRAPHQL_SENSITIVE_SCHEMA_FIELDS":
                        findings.append(
                            ProbeFinding(
                                rule_id=f"{check.id}:api_graphql_deep:sensitive_fields:{path}",
                                title=f"Sensitive Fields Exposed in GraphQL Schema ({path})",
                                severity="High",
                                evidence=issue.message,
                                remediation="Remove sensitive internal/credential fields from public GraphQL object types and enforce field-level authz.",
                                cwe="CWE-213",
                                confidence="CONFIRMED",
                                endpoint=path,
                                method="POST",
                                owasp_api="API3:2023 Broken Object Property Level Authorization",
                            )
                        )

                # Explicit check for recovery secrets & client-controlled role mutation args (Docked API-001/API-002)
                schema_types = data_obj["__schema"].get("types") or []
                recovery_hits: list[str] = []
                role_mutations: list[str] = []
                for t in schema_types:
                    if not isinstance(t, dict) or str(t.get("name", "")).startswith("__"):
                        continue
                    tname = str(t.get("name", ""))
                    for fld in t.get("fields") or []:
                        if not isinstance(fld, dict):
                            continue
                        fname = str(fld.get("name", ""))
                        if any(tok in fname.lower() for tok in ("resetpasswordcode", "backupcode", "verificationcode", "passwordhash")):
                            recovery_hits.append(f"{tname}.{fname}")
                        if tname.lower() == "mutation" and any(k in fname.lower() for k in ("updateuser", "edituser", "setrole")):
                            arg_names = [str(a.get("name", "")).lower() for a in (fld.get("args") or []) if isinstance(a, dict)]
                            if any("role" in a or "input" in a for a in arg_names):
                                role_mutations.append(fname)
                if recovery_hits:
                    findings.append(
                        ProbeFinding(
                            rule_id=f"{check.id}:api_graphql_deep:recovery_secret_fields:{path}",
                            title=f"Account-Recovery Secret Field(s) Exposed in GraphQL Schema ({path})",
                            severity="Critical",
                            evidence=f"Schema exposes sensitive recovery/auth field(s): {', '.join(sorted(set(recovery_hits))[:10])}.",
                            remediation="Remove recovery codes and password hashes from GraphQL object types and enforce strict field-level authorization.",
                            cwe="CWE-200",
                            confidence="CONFIRMED",
                            endpoint=path,
                            method="POST",
                            owasp_api="API3:2023 Broken Object Property Level Authorization",
                        )
                    )
                if role_mutations:
                    findings.append(
                        ProbeFinding(
                            rule_id=f"{check.id}:api_graphql_deep:role_mutation_surface:{path}",
                            title=f"Verify Role-Attribute Authorization on GraphQL Mutation(s): {', '.join(sorted(set(role_mutations)))}",
                            severity="Medium",
                            evidence=f"Schema advertises user-update mutation(s) ({', '.join(sorted(set(role_mutations)))}); verify low-privileged roles cannot modify 'role' or nested objects.",
                            remediation="Treat role/privilege fields strictly as server-controlled and enforce role-based authorization before executing mutations.",
                            cwe="CWE-269",
                            confidence="SIGNAL",
                            finding_type="OBSERVATION",
                            endpoint=path,
                            method="POST",
                            owasp_api="API5:2023 Broken Function Level Authorization",
                        )
                    )

            # Check GraphiQL / Playground UI exposure via GET Accept: text/html
            try:
                ui_resp = await client.get(gql_url, headers={"Accept": "text/html"})
                if ui_resp.status_code == 200 and any(
                    tok in ui_resp.text.lower() for tok in ("graphiql", "graphql playground", "apollo studio")
                ):
                    findings.append(
                        ProbeFinding(
                            rule_id=f"{check.id}:api_graphql_deep:ui_exposed:{path}",
                            title=f"Interactive GraphQL IDE Exposed in Production ({path})",
                            severity="Low",
                            evidence=f"GET {gql_url} returned interactive GraphiQL/Playground HTML.",
                            remediation="Disable GraphiQL / Playground interfaces in production environments.",
                            cwe="CWE-215",
                            finding_type="MISCONFIGURATION",
                            endpoint=path,
                            method="GET",
                            owasp_api="API8:2023 Security Misconfiguration",
                        )
                    )
            except httpx.HTTPError:
                pass

            # Check query depth limit (depth=12)
            try:
                depth_resp = await client.post(gql_url, json={"query": _build_nested_query(12)})
                if depth_resp.status_code == 200:
                    depth_json = depth_resp.json()
                    if isinstance(depth_json, dict) and depth_json.get("data") and not depth_json.get("errors"):
                        findings.append(
                            ProbeFinding(
                                rule_id=f"{check.id}:api_graphql_deep:no_depth_limit:{path}",
                                title=f"Missing GraphQL Query Depth Limit ({path})",
                                severity="Medium",
                                evidence=f"POST {gql_url} accepted a 12-level nested query without depth rejection.",
                                remediation="Enforce a maximum query depth (e.g., <= 7) and cost analysis.",
                                cwe="CWE-770",
                                confidence="CONFIRMED",
                                endpoint=path,
                                method="POST",
                                owasp_api="API4:2023 Unrestricted Resource Consumption",
                            )
                        )
            except (httpx.HTTPError, ValueError):
                pass

            # Check alias amplification (25 aliases)
            try:
                alias_resp = await client.post(gql_url, json={"query": _build_alias_query(25)})
                if alias_resp.status_code == 200:
                    alias_json = alias_resp.json()
                    alias_data = alias_json.get("data") if isinstance(alias_json, dict) else None
                    if isinstance(alias_data, dict) and len(alias_data) >= 25:
                        findings.append(
                            ProbeFinding(
                                rule_id=f"{check.id}:api_graphql_deep:alias_amplification:{path}",
                                title=f"Unrestricted GraphQL Alias Amplification ({path})",
                                severity="Medium",
                                evidence=f"POST {gql_url} resolved 25 aliased fields in a single GraphQL operation.",
                                remediation="Enforce query cost/complexity caps that count aliased fields and limit alias count.",
                                cwe="CWE-770",
                                confidence="CONFIRMED",
                                endpoint=path,
                                method="POST",
                                owasp_api="API4:2023 Unrestricted Resource Consumption",
                            )
                        )
            except (httpx.HTTPError, ValueError):
                pass

            # Check field suggestion leakage when introspection might be off
            try:
                typo_resp = await client.post(gql_url, json={"query": "{ __tirweb_nonexistent_field_xyz }"})
                if typo_resp.status_code in {200, 400} and "did you mean" in typo_resp.text.lower():
                    findings.append(
                        ProbeFinding(
                            rule_id=f"{check.id}:api_graphql_deep:field_suggestions:{path}",
                            title=f"GraphQL Field Suggestion Enumeration Enabled ({path})",
                            severity="Low",
                            evidence=f"POST {gql_url} returned schema field suggestions ('Did you mean...') in error response.",
                            remediation="Disable GraphQL field suggestions in production error formatters.",
                            cwe="CWE-209",
                            finding_type="MISCONFIGURATION",
                            endpoint=path,
                            method="POST",
                            owasp_api="API8:2023 Security Misconfiguration",
                        )
                    )
            except httpx.HTTPError:
                pass

            # Check GraphQL malformed input panic / uncaught exception handling (Docked API-006)
            try:
                panic_resp = await client.post(
                    gql_url,
                    json={"query": 'query { queryUser(filter: { id: "___tirweb_invalid_id___" }) { __typename } }'},
                )
                p_low = panic_resp.text.lower()
                if panic_resp.status_code >= 500 or any(
                    sig in p_low for sig in ("a panic was trapped", "stack trace was logged", "panic: runtime error")
                ):
                    findings.append(
                        ProbeFinding(
                            rule_id=f"{check.id}:api_graphql_deep:server_panic:{path}",
                            title=f"GraphQL Server-Side Panic / Uncaught Exception on Malformed Input ({path})",
                            severity="Medium",
                            evidence=f"POST {gql_url} with malformed filter ID returned HTTP {panic_resp.status_code} indicating an unhandled server panic/exception.",
                            remediation="Validate GraphQL input types before resolver execution, trap exceptions safely, and return controlled GraphQL errors without internal details.",
                            cwe="CWE-248",
                            confidence="CONFIRMED",
                            endpoint=path,
                            method="POST",
                            owasp_api="API8:2023 Security Misconfiguration",
                        )
                    )
            except httpx.HTTPError:
                pass

            # Check unauthenticated access when primary auth is configured
            if ctx.primary_auth.is_authenticated:
                try:
                    async with build_async_client(
                        ctx,
                        follow_redirects=False,
                        use_primary_auth=False,
                        headers={"Content-Type": "application/json"},
                    ) as unauth_client:
                        unauth_resp = await unauth_client.post(gql_url, json={"query": "{ __typename }"})
                        if unauth_resp.status_code == 200 and "data" in unauth_resp.text:
                            findings.append(
                                ProbeFinding(
                                    rule_id=f"{check.id}:api_graphql_deep:unauth_query:{path}",
                                    title=f"GraphQL Endpoint Executes Queries Unauthenticated ({path})",
                                    severity="Medium",
                                    evidence=f"Unauthenticated POST {gql_url} returned HTTP 200 with query data.",
                                    remediation="Require authentication middleware on GraphQL endpoints unless explicitly public.",
                                    cwe="CWE-306",
                                    confidence="SIGNAL",
                                    endpoint=path,
                                    method="POST",
                                    owasp_api="API2:2023 Broken Authentication",
                                )
                            )

                        # Query-level unauthenticated authorization check for sensitive-named schema queries
                        if ctx.api_inventory:
                            for q_ep in ctx.api_inventory.endpoints:
                                if q_ep.protocol == "graphql" and "#query:" in q_ep.path and not q_ep.parameters:
                                    q_name = q_ep.path.split("#query:", 1)[1]
                                    if any(tok in q_name.lower() for tok in ("user", "admin", "account", "order", "audit")):
                                        q_resp = await unauth_client.post(gql_url, json={"query": f"{{ {q_name} {{ __typename }} }}"})
                                        if q_resp.status_code == 200 and '"data"' in q_resp.text and '"errors"' not in q_resp.text:
                                            findings.append(
                                                ProbeFinding(
                                                    rule_id=f"{check.id}:api_graphql_deep:unauth_operation:{q_name}",
                                                    title=f"Sensitive GraphQL Query '{q_name}' Executed Unauthenticated",
                                                    severity="High",
                                                    evidence=f"Unauthenticated query '{q_name}' on {gql_url} returned data without auth errors.",
                                                    remediation="Enforce field/resolver-level authentication and authorization directives on sensitive GraphQL operations.",
                                                    cwe="CWE-285",
                                                    confidence="SIGNAL",
                                                    endpoint=path,
                                                    method="POST",
                                                    owasp_api="API5:2023 Broken Function Level Authorization",
                                                )
                                            )
                except httpx.HTTPError:
                    pass

    return ProbeOutcome(
        findings=findings,
        summary=(
            f"Deep GraphQL assessment flagged {len(findings)} issue(s) across {', '.join(discovered)}."
            if findings
            else (
                f"GraphQL endpoint(s) ({', '.join(discovered)}) passed depth, alias, UI, and introspection checks."
                if discovered
                else "No GraphQL endpoints detected at standard or discovered paths."
            )
        ),
        conclusive=True,
    )
