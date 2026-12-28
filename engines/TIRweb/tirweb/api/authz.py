"""API Specification Validation and Authorization (BOLA, BFLA, BOPLA / Mass Assignment) Probes."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

import httpx

from ..core.evidence import build_repro_curl, capture_http_exchange
from ..core.identities import ROLE_RANK, IdentityPool, IdentityProfile
from ..models import (
    ApiEndpoint,
    ApiInventory,
    AssessmentMode,
    ChecklistItem,
    ProbeFinding,
    ProbeOutcome,
)
from ..probes import ScanContext, build_async_client, resolve_endpoint

_PATH_PARAM_RE = re.compile(r"\{([^}]+)\}")
_NUMERIC_ID_RE = re.compile(r"/(\d+)(?=/|$)")
_DESTRUCTIVE_HINTS = ("delete", "destroy", "drop", "erase", "remove", "payment", "checkout", "transfer", "refund")

PRIVILEGE_PROPERTY_PAYLOAD = {
    "role": "admin",
    "is_admin": True,
    "isAdmin": True,
    "admin": True,
    "account_status": "verified",
}

SENSITIVE_RESPONSE_FIELDS = {
    "password",
    "passwordhash",
    "password_hash",
    "secret",
    "salt",
    "ssn",
    "aadhaar",
    "pan",
    "credit_card",
    "cvv",
    "is_admin",
    "isadmin",
    "permissions",
    "private_key",
}


def _resolve_identity_pool(ctx: ScanContext) -> IdentityPool:
    if ctx.identity_pool and ctx.identity_pool.identities:
        return ctx.identity_pool
    return IdentityPool.from_auth_contexts(ctx.primary_auth, ctx.secondary_auth)


def _materialize_path(ep: ApiEndpoint, sample_id: str = "1") -> str:
    """Replace OpenAPI {id} placeholders with a concrete sample identifier."""
    path = ep.path
    for param in ep.parameters:
        if param.location == "path":
            val = str(param.example) if param.example is not None else sample_id
            path = path.replace(f"{{{param.name}}}", val)
    return _PATH_PARAM_RE.sub(sample_id, path)


def _extract_json_keys(payload: Any, prefix: str = "") -> set[str]:
    keys: set[str] = set()
    if isinstance(payload, dict):
        for k, v in payload.items():
            fk = f"{prefix}.{k}" if prefix else str(k)
            keys.add(fk)
            if isinstance(v, dict):
                keys.update(_extract_json_keys(v, fk))
    elif isinstance(payload, list) and payload and isinstance(payload[0], dict):
        keys.update(_extract_json_keys(payload[0], prefix))
    return keys


def _json_structure(payload: Any) -> Any:
    if isinstance(payload, dict):
        return {k: _json_structure(v) for k, v in sorted(payload.items())}
    if isinstance(payload, list):
        return [_json_structure(payload[0])] if payload else []
    return type(payload).__name__


async def _ensure_inventory(target: str, ctx: ScanContext) -> ApiInventory:
    if ctx.api_inventory is not None:
        return ctx.api_inventory
    from ..discovery.traffic import build_consolidated_inventory

    inv = await build_consolidated_inventory(
        target, ctx, probe_common_specs=ctx.assessment_mode != AssessmentMode.PASSIVE
    )
    ctx.api_inventory = inv
    return inv


async def probe_api_spec_validation(
    target: str, check: ChecklistItem, ctx: ScanContext
) -> ProbeOutcome:
    """Validate ingested OpenAPI/GraphQL specifications and summarize discovered API inventory."""
    inv = await _ensure_inventory(target, ctx)
    if not inv.endpoints and not inv.spec_issues:
        return ProbeOutcome(
            findings=[],
            summary="No API specifications or endpoints discovered to validate (pass --spec, --har, or --endpoint).",
            conclusive=False,
        )

    findings: list[ProbeFinding] = []
    for idx, issue in enumerate(inv.spec_issues, start=1):
        ftype = "MISCONFIGURATION" if issue.severity in {"High", "Medium"} else "OBSERVATION"
        findings.append(
            ProbeFinding(
                rule_id=f"{check.id}:api_spec_validate:{issue.code}:{idx}",
                title=f"API Spec Validation: {issue.code} ({issue.location or 'root'})",
                severity=issue.severity,
                evidence=issue.message,
                remediation="Update the OpenAPI/GraphQL specification to define security schemes, valid schemas, and remove deprecated operations.",
                cwe="CWE-1059",
                confidence="CONFIRMED" if issue.severity != "Info" else "SIGNAL",
                finding_type=ftype,  # type: ignore[arg-type]
                endpoint=issue.location or None,
                owasp_api="API9:2023 Improper Inventory Management",
            )
        )

    return ProbeOutcome(
        findings=findings,
        summary=(
            f"API inventory consolidated {len(inv.endpoints)} endpoint(s) across {len(inv.api_versions) or 1} version(s); "
            f"detected {len(findings)} specification issue(s)."
        ),
        conclusive=True,
    )


async def probe_api_bola_matrix(
    target: str, check: ChecklistItem, ctx: ScanContext
) -> ProbeOutcome:
    """
    OWASP API1:2023 (BOLA / IDOR): Compare object-level access across multiple identities
    and test cross-identity object identifier substitution.
    """
    if ctx.assessment_mode == AssessmentMode.PASSIVE:
        return ProbeOutcome(
            findings=[],
            summary="SKIPPED_PASSIVE_MODE: BOLA active identity matrix requires safe_active or comprehensive mode.",
            conclusive=False,
        )

    pool = _resolve_identity_pool(ctx)
    authed = pool.authenticated_identities()
    if len(authed) < 2:
        return ProbeOutcome(
            findings=[],
            summary="SKIPPED_INSUFFICIENT_IDENTITIES: Provide --identities or both --auth-file and --secondary-auth-file for BOLA testing.",
            conclusive=False,
        )

    inv = await _ensure_inventory(target, ctx)
    candidate_eps = [
        ep
        for ep in inv.endpoints
        if ep.protocol == "rest"
        and ep.method == "GET"
        and (_PATH_PARAM_RE.search(ep.path) or _NUMERIC_ID_RE.search(ep.path) or "object-id-parameter" in ep.risk_indicators)
    ]
    if not candidate_eps:
        candidate_eps = [ep for ep in inv.endpoints if ep.protocol == "rest" and ep.method == "GET"][:10]

    if not candidate_eps:
        return ProbeOutcome(
            findings=[],
            summary="SKIPPED_NO_ENDPOINTS: No REST endpoints available for BOLA comparison.",
            conclusive=False,
        )

    findings: list[ProbeFinding] = []
    tested = 0
    primary = authed[-1]
    secondary = authed[0]

    async with build_async_client(ctx, follow_redirects=False, use_primary_auth=False) as client:
        for ep in candidate_eps[:15]:
            sample_id = primary.owned_ids[0] if primary.owned_ids else "1"
            concrete_path = _materialize_path(ep, sample_id=sample_id)
            url = resolve_endpoint(target, concrete_path)
            tested += 1

            try:
                resp_a = await client.get(url, headers=primary.auth.to_http_headers())
                resp_b = await client.get(url, headers=secondary.auth.to_http_headers())
            except httpx.HTTPError:
                continue

            if 200 <= resp_a.status_code < 300 and 200 <= resp_b.status_code < 300:
                digest_a = hashlib.sha256(resp_a.content).hexdigest()
                digest_b = hashlib.sha256(resp_b.content).hexdigest()
                try:
                    struct_match = json.dumps(_json_structure(resp_a.json())) == json.dumps(
                        _json_structure(resp_b.json())
                    )
                except ValueError:
                    struct_match = False

                if digest_a == digest_b or struct_match:
                    req_ev, resp_ev = capture_http_exchange(resp_b.request, resp_b)
                    findings.append(
                        ProbeFinding(
                            rule_id=f"{check.id}:api_bola_matrix:{concrete_path}",
                            title=f"Potential BOLA / Cross-User Object Access on '{concrete_path}'",
                            severity="Critical",
                            evidence=(
                                f"GET {url} returned HTTP {resp_a.status_code} for '{primary.name}' ({primary.role}) "
                                f"and HTTP {resp_b.status_code} for '{secondary.name}' ({secondary.role}) with matching "
                                f"{'payload digest' if digest_a == digest_b else 'JSON schema'}."
                            ),
                            remediation="Enforce server-side object ownership/tenant checks on every resource identifier before returning records.",
                            cwe="CWE-639",
                            confidence="SIGNAL",
                            endpoint=concrete_path,
                            method="GET",
                            role=secondary.role,
                            owasp_api="API1:2023 Broken Object Level Authorization",
                            request_evidence=req_ev,
                            response_evidence=resp_ev,
                            reproduction=build_repro_curl("GET", url, headers=secondary.auth.to_http_headers()),
                        )
                    )

            # Explicit owned-ID cross-substitution when identities declare owned_ids
            if primary.owned_ids and secondary.owned_ids and _PATH_PARAM_RE.search(ep.path):
                target_id = primary.owned_ids[0]
                if target_id not in secondary.owned_ids:
                    cross_path = _materialize_path(ep, sample_id=target_id)
                    cross_url = resolve_endpoint(target, cross_path)
                    try:
                        cross_resp = await client.get(cross_url, headers=secondary.auth.to_http_headers())
                    except httpx.HTTPError:
                        continue
                    if 200 <= cross_resp.status_code < 300:
                        req_ev, resp_ev = capture_http_exchange(cross_resp.request, cross_resp)
                        findings.append(
                            ProbeFinding(
                                rule_id=f"{check.id}:api_bola_matrix:owned_id_cross:{cross_path}",
                                title=f"Confirmed Cross-User Owned Object Access on '{cross_path}'",
                                severity="Critical",
                                evidence=(
                                    f"Identity '{secondary.name}' ({secondary.role}) accessed resource ID '{target_id}' "
                                    f"owned by '{primary.name}' with HTTP {cross_resp.status_code}."
                                ),
                                remediation="Verify the authenticated subject owns the requested resource ID and return HTTP 403/404 otherwise.",
                                cwe="CWE-639",
                                confidence="CONFIRMED",
                                endpoint=cross_path,
                                method="GET",
                                role=secondary.role,
                                owasp_api="API1:2023 Broken Object Level Authorization",
                                request_evidence=req_ev,
                                response_evidence=resp_ev,
                                reproduction=build_repro_curl("GET", cross_url, headers=secondary.auth.to_http_headers()),
                            )
                        )

    return ProbeOutcome(
        findings=findings,
        summary=(
            f"BOLA matrix tested {tested} endpoint(s) across {len(authed)} identities; flagged {len(findings)} issue(s)."
            if findings
            else f"BOLA matrix verified isolation across {tested} endpoint(s)."
        ),
        conclusive=tested > 0,
    )


async def probe_api_bfla_matrix(
    target: str, check: ChecklistItem, ctx: ScanContext
) -> ProbeOutcome:
    """
    OWASP API5:2023 (BFLA): Test role-based endpoint & HTTP method authorization across
    anonymous, user, manager, admin, and service identities.
    """
    if ctx.assessment_mode == AssessmentMode.PASSIVE:
        return ProbeOutcome(
            findings=[],
            summary="SKIPPED_PASSIVE_MODE: BFLA matrix requires safe_active or comprehensive mode.",
            conclusive=False,
        )

    pool = _resolve_identity_pool(ctx)
    ordered = pool.ensure_anonymous()
    if len(ordered) < 2:
        return ProbeOutcome(
            findings=[],
            summary="SKIPPED_NO_AUTH: Configure --identities or --auth-file to compare privilege tiers.",
            conclusive=False,
        )

    inv = await _ensure_inventory(target, ctx)
    rest_eps = [ep for ep in inv.endpoints if ep.protocol == "rest"]
    if not rest_eps:
        return ProbeOutcome(
            findings=[],
            summary="SKIPPED_NO_ENDPOINTS: No REST endpoints discovered for BFLA evaluation.",
            conclusive=False,
        )

    findings: list[ProbeFinding] = []
    tested = 0
    highest_identity = ordered[-1]

    async with build_async_client(ctx, follow_redirects=False, use_primary_auth=False) as client:
        for ep in rest_eps[:20]:
            if ep.method not in {"GET", "HEAD", "OPTIONS"} and ctx.assessment_mode != AssessmentMode.COMPREHENSIVE:
                continue
            if any(tok in ep.path.lower() for tok in _DESTRUCTIVE_HINTS) and ep.method != "GET":
                continue

            concrete_path = _materialize_path(ep)
            url = resolve_endpoint(target, concrete_path)
            tested += 1
            statuses: dict[str, tuple[IdentityProfile, httpx.Response]] = {}

            for ident in ordered:
                try:
                    resp = await client.request(ep.method, url, headers=ident.auth.to_http_headers())
                    statuses[ident.name] = (ident, resp)
                except httpx.HTTPError:
                    continue

            high_entry = statuses.get(highest_identity.name)
            if not high_entry or not (200 <= high_entry[1].status_code < 300):
                continue

            is_admin_route = any(k in concrete_path.lower() for k in ("/admin", "/manage", "/internal", "/roles", "/audit"))
            for ident, resp in statuses.values():
                if ident.name == highest_identity.name:
                    continue
                if ROLE_RANK.get(ident.role, 0) >= ROLE_RANK.get(highest_identity.role, 0) and ident.role != "anonymous":
                    continue
                if 200 <= resp.status_code < 300 and (ep.auth_required is True or is_admin_route or ident.role != "anonymous"):
                    req_ev, resp_ev = capture_http_exchange(resp.request, resp)
                    is_confirmed = ident.role == "anonymous" and ep.auth_required is True
                    findings.append(
                        ProbeFinding(
                            rule_id=f"{check.id}:api_bfla_matrix:{ident.role}:{ep.method}:{concrete_path}",
                            title=f"BFLA: '{ident.role}' Role Reached {ep.method} '{concrete_path}' (HTTP {resp.status_code})",
                            severity="Critical" if is_admin_route or ep.method != "GET" else "High",
                            evidence=(
                                f"{ep.method} {url} returned HTTP {resp.status_code} for '{ident.name}' (role={ident.role}) "
                                f"and HTTP {high_entry[1].status_code} for '{highest_identity.name}' (role={highest_identity.role})."
                            ),
                            remediation="Enforce explicit role/permission guards per HTTP method and route on the API gateway and service handlers.",
                            cwe="CWE-285",
                            confidence="CONFIRMED" if is_confirmed else "SIGNAL",
                            endpoint=concrete_path,
                            method=ep.method,
                            role=ident.role,
                            owasp_api="API5:2023 Broken Function Level Authorization",
                            request_evidence=req_ev,
                            response_evidence=resp_ev,
                            reproduction=build_repro_curl(ep.method, url, headers=ident.auth.to_http_headers()),
                        )
                    )

    return ProbeOutcome(
        findings=findings,
        summary=(
            f"BFLA matrix evaluated {tested} endpoint(s); flagged {len(findings)} authorization gap(s)."
            if findings
            else f"BFLA matrix verified role isolation across {tested} endpoint(s)."
        ),
        conclusive=tested > 0,
    )


async def probe_api_bopla(
    target: str, check: ChecklistItem, ctx: ScanContext
) -> ProbeOutcome:
    """
    OWASP API3:2023 (BOPLA / Mass Assignment & Excessive Data Exposure):
    Compare live API response properties against documented schemas and optionally test
    unexpected privilege-property acceptance in comprehensive mode.
    """
    if ctx.assessment_mode == AssessmentMode.PASSIVE:
        return ProbeOutcome(
            findings=[],
            summary="SKIPPED_PASSIVE_MODE: BOPLA live schema comparison requires safe_active or comprehensive mode.",
            conclusive=False,
        )

    inv = await _ensure_inventory(target, ctx)
    rest_eps = [ep for ep in inv.endpoints if ep.protocol == "rest"]
    if not rest_eps:
        return ProbeOutcome(
            findings=[],
            summary="SKIPPED_NO_ENDPOINTS: No REST endpoints available for BOPLA inspection.",
            conclusive=False,
        )

    findings: list[ProbeFinding] = []
    inspected = 0

    async with build_async_client(ctx, follow_redirects=False) as client:
        for ep in rest_eps[:15]:
            concrete_path = _materialize_path(ep)
            url = resolve_endpoint(target, concrete_path)

            if ep.method == "GET":
                try:
                    resp = await client.get(url)
                except httpx.HTTPError:
                    continue
                inspected += 1
                if 200 <= resp.status_code < 300:
                    try:
                        body = resp.json()
                    except ValueError:
                        continue
                    live_keys = _extract_json_keys(body)
                    leaf_lower = {k.rsplit(".", 1)[-1].lower(): k for k in live_keys}

                    sensitive_hits = sorted(
                        leaf_lower[s] for s in SENSITIVE_RESPONSE_FIELDS if s in leaf_lower
                    )
                    if sensitive_hits:
                        req_ev, resp_ev = capture_http_exchange(resp.request, resp)
                        findings.append(
                            ProbeFinding(
                                rule_id=f"{check.id}:api_bopla:sensitive_props:{concrete_path}",
                                title=f"Sensitive Property Exposure in API Response ('{concrete_path}')",
                                severity="High",
                                evidence=f"GET {url} returned sensitive field(s): {', '.join(sensitive_hits)}.",
                                remediation="Apply strict server-side DTO/response allowlisting so sensitive fields are never serialized.",
                                cwe="CWE-213",
                                confidence="CONFIRMED",
                                endpoint=concrete_path,
                                method="GET",
                                owasp_api="API3:2023 Broken Object Property Level Authorization",
                                request_evidence=req_ev,
                                response_evidence=resp_ev,
                            )
                        )

                    if ep.response_fields:
                        spec_leaves = {f.rsplit(".", 1)[-1].lower() for f in ep.response_fields}
                        undocumented = sorted(
                            orig for leaf, orig in leaf_lower.items() if leaf not in spec_leaves
                        )
                        if undocumented:
                            findings.append(
                                ProbeFinding(
                                    rule_id=f"{check.id}:api_bopla:undocumented_props:{concrete_path}",
                                    title=f"Undocumented Response Properties Exposed ('{concrete_path}')",
                                    severity="Medium",
                                    evidence=f"Response included {len(undocumented)} undocumented field(s): {', '.join(undocumented[:8])}.",
                                    remediation="Align DTO projection with the OpenAPI response schema and strip excess fields.",
                                    cwe="CWE-213",
                                    confidence="SIGNAL",
                                    finding_type="MISCONFIGURATION",
                                    endpoint=concrete_path,
                                    method="GET",
                                    owasp_api="API3:2023 Broken Object Property Level Authorization",
                                )
                            )

            elif (
                ctx.assessment_mode == AssessmentMode.COMPREHENSIVE
                and ep.method in {"POST", "PUT", "PATCH"}
                and not any(tok in ep.path.lower() for tok in _DESTRUCTIVE_HINTS)
            ):
                base_payload: dict[str, Any] = {
                    field_name: ("audit@example.invalid" if "email" in field_name.lower() else "tirweb_test")
                    for field_name in list(ep.request_body_fields)[:5]
                }
                base_payload.update(PRIVILEGE_PROPERTY_PAYLOAD)
                try:
                    resp = await client.request(ep.method, url, json=base_payload)
                except httpx.HTTPError:
                    continue
                inspected += 1
                if 200 <= resp.status_code < 300:
                    try:
                        resp_json = resp.json()
                    except ValueError:
                        resp_json = {}
                    reflected_privs = [
                        k for k, v in PRIVILEGE_PROPERTY_PAYLOAD.items()
                        if isinstance(resp_json, dict) and resp_json.get(k) == v
                    ]
                    if reflected_privs:
                        req_ev, resp_ev = capture_http_exchange(resp.request, resp)
                        findings.append(
                            ProbeFinding(
                                rule_id=f"{check.id}:api_bopla:mass_assignment:{ep.method}:{concrete_path}",
                                title=f"Mass Assignment Accepted Privilege Property on {ep.method} '{concrete_path}'",
                                severity="Critical",
                                evidence=(
                                    f"{ep.method} {url} returned HTTP {resp.status_code} and echoed injected privilege "
                                    f"property(ies): {', '.join(reflected_privs)}."
                                ),
                                remediation="Bind incoming JSON strictly to explicit allowlisted input DTOs; reject unknown/privileged properties.",
                                cwe="CWE-915",
                                confidence="CONFIRMED",
                                endpoint=concrete_path,
                                method=ep.method,
                                owasp_api="API3:2023 Broken Object Property Level Authorization",
                                request_evidence=req_ev,
                                response_evidence=resp_ev,
                            )
                        )

    return ProbeOutcome(
        findings=findings,
        summary=(
            f"BOPLA inspected {inspected} endpoint(s); flagged {len(findings)} property-level exposure/mass-assignment issue(s)."
            if findings
            else f"BOPLA inspected {inspected} endpoint(s); no sensitive or mass-assigned properties detected."
        ),
        conclusive=inspected > 0,
    )
