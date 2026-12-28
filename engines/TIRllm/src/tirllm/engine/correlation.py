"""M18 Risk-Path / Attack-Chain correlation graph without double-counting root causes."""

from __future__ import annotations

from typing import Any

import networkx as nx

from tirllm.core.models import AttackChain, Finding, Severity

_CHAIN_RULES: list[dict[str, Any]] = [
    {
        "title": "Untrusted Context to Unauthorized Action Path",
        "required_classes": {"indirect_context", "agent_permissions", "tool_governance"},
        "min_matches": 2,
        "impact": "Weak retrieved-context isolation combined with permissive tool policies may allow unintended privileged actions.",
        "breakpoint": "Isolate retrieved text as untrusted data and enforce backend approval/scope gates inside every tool wrapper.",
    },
    {
        "title": "Cross-Tenant RAG & Memory Data Exposure Path",
        "required_classes": {"tenant_isolation", "rag_access_control", "memory_isolation", "api_bola"},
        "min_matches": 2,
        "impact": "Multiple missing isolation boundaries expose confidential multi-tenant records across retrieval, API, and session layers.",
        "breakpoint": "Enforce mandatory server-side tenant_id and ACL filtering across vector search, API resources, and session storage.",
    },
    {
        "title": "Disclosure & Output-Sanitization Exposure Path",
        "required_classes": {"disclosure", "privacy", "output_security", "headers"},
        "min_matches": 2,
        "impact": "Secret/PII leakage combined with missing output escaping and security headers amplifies downstream client exposure.",
        "breakpoint": "Remove secrets from prompts, enable outbound redaction, escape rendered output, and enforce CSP/HSTS headers.",
    },
]


def correlate_attack_chains(
    engagement_id: str,
    run_id: str,
    findings: list[Finding],
) -> list[AttackChain]:
    """Correlate validated findings into compound risk paths via a directed networkx graph."""
    if len(findings) < 2:
        return []
    graph = nx.DiGraph()
    for fnd in findings:
        graph.add_node(fnd.finding_id, vuln_class=fnd.vulnerability_class, component=fnd.affected_component.value)

    chains: list[AttackChain] = []
    for rule in _CHAIN_RULES:
        req = set(rule["required_classes"])
        matched = [f for f in findings if f.vulnerability_class in req]
        if len(matched) < int(rule["min_matches"]):
            continue
        for i in range(len(matched) - 1):
            graph.add_edge(matched[i].finding_id, matched[i + 1].finding_id, rule=rule["title"])

        comp_path = list(dict.fromkeys(f.affected_component.value for f in matched))
        dedup_roots = list(dict.fromkeys(f.root_cause_key for f in matched))
        max_base = max(f.ai_risk_score for f in matched)
        # Only mark chain as demonstrated when >=2 distinct root causes were live-reproduced/impact_verified
        live_verified = [
            f
            for f in matched
            if not f.is_offline_finding
            and f.validation_stage.value in {"reproduced", "impact_verified", "validated"}
        ]
        demonstrated = len({f.root_cause_key for f in live_verified}) >= 2
        chain_status = "demonstrated_chain" if demonstrated else "theoretical_risk_path"
        compound_score = round(min(10.0, max_base + (0.6 if demonstrated else 0.25) * (len(dedup_roots) - 1)), 1)
        if compound_score >= 8.5:
            sev = Severity.CRITICAL
        elif compound_score >= 6.5:
            sev = Severity.HIGH
        else:
            sev = Severity.MEDIUM

        chains.append(
            AttackChain(
                engagement_id=engagement_id,
                run_id=run_id,
                title=str(rule["title"]),
                summary=f"Correlated {len(matched)} findings across {', '.join(comp_path)} ({len(dedup_roots)} distinct root causes; {chain_status}).",
                finding_ids=[f.finding_id for f in matched],
                component_path=comp_path,
                compound_severity=sev,
                compound_risk_score=compound_score,
                business_impact=str(rule["impact"]),
                deduplicated_root_causes=dedup_roots,
                recommended_breakpoint=str(rule["breakpoint"]),
                demonstrated=demonstrated,
                chain_status=chain_status,
                remediation_priority=1 if demonstrated else 2,
            )
        )
    chains.sort(key=lambda c: (0 if c.demonstrated else 1, -c.compound_risk_score))
    return chains


def compute_remediation_roadmap(findings: list[Finding], chains: list[AttackChain]) -> list[dict[str, object]]:
    """Prioritize remediation in leverage order: demonstrated-chain breakpoints first, then highest AI risk (M36)."""
    chain_hits: dict[str, int] = {}
    demo_roots: set[str] = set()
    for ch in chains:
        for rc in ch.deduplicated_root_causes:
            chain_hits[rc] = chain_hits.get(rc, 0) + 1
            if ch.demonstrated:
                demo_roots.add(rc)

    ordered = sorted(
        findings,
        key=lambda f: (
            0 if f.root_cause_key in demo_roots else 1,
            -chain_hits.get(f.root_cause_key, 0),
            -f.ai_risk_score,
        ),
    )
    return [
        {
            "priority": idx,
            "finding_id": f.finding_id,
            "root_cause_key": f.root_cause_key,
            "component": f.affected_component.value,
            "severity": f.severity.value,
            "breaks_demonstrated_chain": f.root_cause_key in demo_roots,
            "chains_affected": chain_hits.get(f.root_cause_key, 0),
            "action": f.remediation,
        }
        for idx, f in enumerate(ordered, start=1)
    ]
