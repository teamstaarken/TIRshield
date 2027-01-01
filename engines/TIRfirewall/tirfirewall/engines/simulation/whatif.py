"""What-if analysis of a proposed firewall rule change (AlgoSec/Batfish-class).

Clones `NormalizedFirewallConfig` strictly in-memory — NEVER modifies devices or
stored configurations — and computes exact before/after delta across findings,
attack paths, and risk score.
"""

from __future__ import annotations

from typing import Any

from tirfirewall.core.models import FirewallRule, NormalizedFirewallConfig
from tirfirewall.engines.attack_path.engine import analyze_attack_paths
from tirfirewall.engines.nat.engine import analyze_nat_security
from tirfirewall.engines.risk.engine import compute_overall_risk, deduplicate_and_score_findings
from tirfirewall.engines.rulebase.engine import analyze_rulebase


def run_whatif_analysis(
    norm: NormalizedFirewallConfig,
    change_spec: dict[str, Any],
) -> dict[str, Any]:
    """Simulate add | modify | delete of a proposed rule and compute full security delta."""
    op = str(change_spec.get("operation", "add")).strip().lower()
    if op not in ("add", "modify", "delete"):
        raise ValueError("change_spec.operation must be one of: add, modify, delete")

    # Baseline evaluation
    b_rb, _, _ = analyze_rulebase(norm)
    b_nat = analyze_nat_security(norm)
    b_findings = deduplicate_and_score_findings(b_rb + b_nat, norm)
    b_rating, b_score = compute_overall_risk(b_findings)
    b_paths = {tuple(p.hops): p for p in analyze_attack_paths(norm)}

    # Clone in-memory (strictly non-mutating!)
    cand = norm.model_copy(deep=True)
    rule_data = change_spec.get("rule", {})
    rid = str(rule_data.get("rule_id") or change_spec.get("rule_id") or "WHATIF-1")

    if op == "delete":
        before_cnt = len(cand.rules)
        cand.rules = [r for r in cand.rules if r.rule_id != rid]
        if len(cand.rules) == before_cnt:
            raise ValueError(f"Rule ID '{rid}' not found in configuration for delete what-if.")
    elif op == "modify":
        target = next((r for r in cand.rules if r.rule_id == rid), None)
        if target is None:
            raise ValueError(f"Rule ID '{rid}' not found in configuration for modify what-if.")
        for k, v in rule_data.items():
            if k != "rule_id" and hasattr(target, k):
                setattr(target, k, v)
    else:  # add
        insert_order = int(rule_data.get("order", 1))
        new_rule = FirewallRule(
            rule_id=rid,
            name=str(rule_data.get("name", f"Proposed-{rid}")),
            policy_table=str(rule_data.get("policy_table", cand.rules[0].policy_table if cand.rules else "default")),
            order=insert_order,
            source_zones=list(rule_data.get("source_zones", ["any"])),
            destination_zones=list(rule_data.get("destination_zones", ["any"])),
            source_addresses=list(rule_data.get("source_addresses", ["any"])),
            destination_addresses=list(rule_data.get("destination_addresses", ["any"])),
            services=list(rule_data.get("services", ["any"])),
            action=str(rule_data.get("action", "allow")).lower(),
            enabled=bool(rule_data.get("enabled", True)),
            logging_enabled=rule_data.get("logging_enabled", True),
            comment=str(rule_data.get("comment", "What-if proposed rule")),
            raw_snippet=f"[PROPOSED] {rid}: {rule_data}",
        )
        cand.rules.append(new_rule)
        cand.rules.sort(key=lambda r: r.order)
        for idx, r in enumerate(cand.rules, start=1):
            r.order = idx

    # Candidate evaluation
    c_rb, _, _ = analyze_rulebase(cand)
    c_nat = analyze_nat_security(cand)
    c_findings = deduplicate_and_score_findings(c_rb + c_nat, cand)
    c_rating, c_score = compute_overall_risk(c_findings)
    c_paths = {tuple(p.hops): p for p in analyze_attack_paths(cand)}

    b_fps = {f.fingerprint: f for f in b_findings}
    c_fps = {f.fingerprint: f for f in c_findings}
    new_f = [
        {"check_id": f.check_id, "severity": f.severity.value, "title": f.title}
        for fp, f in c_fps.items() if fp not in b_fps
    ]
    resolved_f = [
        {"check_id": f.check_id, "severity": f.severity.value, "title": f.title}
        for fp, f in b_fps.items() if fp not in c_fps
    ]
    new_paths = [" -> ".join(h) for h in c_paths if h not in b_paths]
    closed_paths = [" -> ".join(h) for h in b_paths if h not in c_paths]

    verdict = "APPROVE_CANDIDATE" if (not new_f and not new_paths) else (
        "REJECT_OR_TIGHTEN" if any(x["severity"] in ("Critical", "High") for x in new_f) or new_paths else "REVIEW_REQUIRED"
    )
    return {
        "operation": op,
        "target_rule_id": rid,
        "verdict": verdict,
        "baseline_risk": {"rating": b_rating.value, "score": b_score, "findings": len(b_findings)},
        "proposed_risk": {"rating": c_rating.value, "score": c_score, "findings": len(c_findings)},
        "risk_score_delta": round(c_score - b_score, 1),
        "new_findings": new_f,
        "resolved_findings": resolved_f,
        "newly_opened_attack_paths": new_paths,
        "closed_attack_paths": closed_paths,
        "disclaimer": "In-memory what-if simulation only. TIRfirewall v1.0.0 NEVER deploys changes to live devices.",
    }
