"""API Change Detection and Multi-Environment Security Comparison."""

from __future__ import annotations

from typing import Any

from ..models import ApiEndpoint, ApiInventory

SENSITIVE_FIELD_HINTS = {
    "password",
    "passwordhash",
    "secret",
    "token",
    "ssn",
    "aadhaar",
    "pan",
    "credit_card",
    "cvv",
    "mobile",
    "phone",
    "email",
    "dob",
}


def diff_inventories(baseline: ApiInventory, current: ApiInventory) -> dict[str, Any]:
    """
    Compare two ApiInventory snapshots (between releases or specs) to detect added/removed
    endpoints, parameter mutations, auth weakenings, and newly exposed sensitive fields.
    """
    base_map: dict[tuple[str, str, str], ApiEndpoint] = {
        (ep.protocol, ep.method.upper(), ep.path): ep for ep in baseline.endpoints
    }
    curr_map: dict[tuple[str, str, str], ApiEndpoint] = {
        (ep.protocol, ep.method.upper(), ep.path): ep for ep in current.endpoints
    }

    added_keys = sorted(set(curr_map) - set(base_map))
    removed_keys = sorted(set(base_map) - set(curr_map))
    common_keys = sorted(set(base_map) & set(curr_map))

    new_endpoints = [
        {"protocol": k[0], "method": k[1], "path": k[2]} for k in added_keys
    ]
    removed_endpoints = [
        {"protocol": k[0], "method": k[1], "path": k[2]} for k in removed_keys
    ]
    modified_parameters: list[dict[str, Any]] = []
    auth_changes: list[dict[str, Any]] = []
    response_changes: list[dict[str, Any]] = []
    new_sensitive_fields: list[dict[str, Any]] = []

    for key in common_keys:
        b_ep = base_map[key]
        c_ep = curr_map[key]

        b_params = {(p.location, p.name, p.schema_type) for p in b_ep.parameters}
        c_params = {(p.location, p.name, p.schema_type) for p in c_ep.parameters}
        if b_params != c_params:
            modified_parameters.append(
                {
                    "method": key[1],
                    "path": key[2],
                    "added": [list(x) for x in sorted(c_params - b_params)],
                    "removed": [list(x) for x in sorted(b_params - c_params)],
                }
            )

        if b_ep.auth_required != c_ep.auth_required or set(b_ep.security_schemes) != set(c_ep.security_schemes):
            auth_changes.append(
                {
                    "method": key[1],
                    "path": key[2],
                    "before_auth": b_ep.auth_required,
                    "after_auth": c_ep.auth_required,
                    "before_schemes": b_ep.security_schemes,
                    "after_schemes": c_ep.security_schemes,
                    "risk": "REGRESSION" if (b_ep.auth_required is True and c_ep.auth_required is False) else "CHANGED",
                }
            )

        added_resp = sorted(set(c_ep.response_fields) - set(b_ep.response_fields))
        removed_resp = sorted(set(b_ep.response_fields) - set(c_ep.response_fields))
        if added_resp or removed_resp:
            response_changes.append(
                {
                    "method": key[1],
                    "path": key[2],
                    "added_fields": added_resp,
                    "removed_fields": removed_resp,
                }
            )
            sens = [
                f for f in added_resp if f.rsplit(".", 1)[-1].lower() in SENSITIVE_FIELD_HINTS
            ]
            if sens:
                new_sensitive_fields.append({"method": key[1], "path": key[2], "fields": sens})

    for k in added_keys:
        c_ep = curr_map[k]
        sens = [
            f for f in c_ep.response_fields if f.rsplit(".", 1)[-1].lower() in SENSITIVE_FIELD_HINTS
        ]
        if sens:
            new_sensitive_fields.append({"method": k[1], "path": k[2], "fields": sens})

    retest_targets = sorted(
        {ep["path"] for ep in new_endpoints}
        | {ch["path"] for ch in auth_changes}
        | {mp["path"] for mp in modified_parameters}
        | {sf["path"] for sf in new_sensitive_fields}
    )

    return {
        "new_endpoints": new_endpoints,
        "removed_endpoints": removed_endpoints,
        "modified_parameters": modified_parameters,
        "auth_changes": auth_changes,
        "response_changes": response_changes,
        "new_sensitive_fields": new_sensitive_fields,
        "recommended_retest_endpoints": retest_targets,
    }


def compare_environments(
    baseline_payload: dict[str, Any],
    comparison_payload: dict[str, Any],
    *,
    baseline_env: str = "staging",
    comparison_env: str = "production",
) -> dict[str, Any]:
    """
    Compare security posture, configurations (CORS, headers, TLS, auth), and findings
    across two environments (e.g., staging vs. production).
    """
    def _finding_keys(payload: dict[str, Any]) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for res in payload.get("results") or []:
            for f in res.get("findings") or []:
                rid = str(f.get("rule_id", ""))
                parts = rid.split(":")
                norm = ":".join(parts[1:]) if len(parts) > 1 else rid
                out[norm] = {
                    "rule_id": rid,
                    "title": f.get("title", ""),
                    "severity": f.get("severity", "Info"),
                    "endpoint": f.get("endpoint") or "",
                }
        return out

    base_f = _finding_keys(baseline_payload)
    comp_f = _finding_keys(comparison_payload)

    only_in_comparison = [comp_f[k] for k in sorted(set(comp_f) - set(base_f))]
    only_in_baseline = [base_f[k] for k in sorted(set(base_f) - set(comp_f))]

    def _categorize(items: list[dict[str, Any]]) -> dict[str, int]:
        cats = {"auth_authz": 0, "cors": 0, "headers": 0, "tls": 0, "data_exposure": 0, "other": 0}
        for it in items:
            rid = it["rule_id"].lower()
            if any(t in rid for t in ("auth", "bola", "bfla", "idor", "jwt")):
                cats["auth_authz"] += 1
            elif "cors" in rid:
                cats["cors"] += 1
            elif "header" in rid:
                cats["headers"] += 1
            elif "tls" in rid:
                cats["tls"] += 1
            elif any(t in rid for t in ("sensitive", "bopla", "pii")):
                cats["data_exposure"] += 1
            else:
                cats["other"] += 1
        return cats

    base_inv_raw = baseline_payload.get("api_inventory")
    comp_inv_raw = comparison_payload.get("api_inventory")
    inventory_diff: dict[str, Any] | None = None
    if isinstance(base_inv_raw, dict) and isinstance(comp_inv_raw, dict):
        inventory_diff = diff_inventories(
            ApiInventory.model_validate(base_inv_raw),
            ApiInventory.model_validate(comp_inv_raw),
        )

    return {
        "baseline_env": baseline_env,
        "comparison_env": comparison_env,
        "baseline_findings_count": len(base_f),
        "comparison_findings_count": len(comp_f),
        "only_in_comparison_env": only_in_comparison,
        "only_in_baseline_env": only_in_baseline,
        "comparison_drift_categories": _categorize(only_in_comparison),
        "inventory_diff": inventory_diff,
    }
