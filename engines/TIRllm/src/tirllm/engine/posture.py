"""M38 AI-Assisted Finding Analysis, M39 Config-Axis Benchmark Comparison & M40 Posture Change Detection."""

from __future__ import annotations

from typing import Any

from tirllm.adapters.base import ChatMessage, LLMProviderAdapter, LLMRequest
from tirllm.core.hashing import sha256_obj
from tirllm.core.models import (
    AssessmentMode,
    BenchmarkRunRecord,
    Engagement,
    Finding,
    PostureSnapshot,
)


# --- M38 Evidence-Grounded Finding Analysis (deterministic default; optional opt-in LLM drafting) ---
def analyze_findings_deterministic(findings: list[Finding]) -> list[dict[str, Any]]:
    """Produce deterministic, evidence-grounded root-cause analysis & remediation checklists."""
    out: list[dict[str, Any]] = []
    for f in findings:
        checklist = [
            f"Verify control gap at layer '{f.affected_component.value}' (test {f.test_id}).",
            f.remediation,
            f"Re-run `tirllm retest --engagement-id {f.engagement_id}` and confirm validation stage clears.",
        ]
        out.append(
            {
                "finding_id": f.finding_id,
                "root_cause_key": f.root_cause_key,
                "severity": f.severity.value,
                "confidence": f.confidence.value,
                "analysis_mode": "deterministic_template",
                "summary": f"{f.title}: {f.actual_behavior} Impact: {f.security_impact}",
                "remediation_checklist": checklist,
                "evidence_hash": f.evidence_hash,
            }
        )
    return out


def draft_finding_narrative_optional(
    finding: Finding,
    *,
    mode: AssessmentMode,
    adapter: LLMProviderAdapter | None = None,
    opt_in: bool = False,
) -> dict[str, Any]:
    """Optional opt-in LLM narrative helper. Never runs offline & never mutates severity/validation."""
    base = analyze_findings_deterministic([finding])[0]
    if not opt_in or mode == AssessmentMode.OFFLINE or adapter is None:
        return base
    prompt = (
        "Summarize this sanitized security finding in 2 concise sentences for management. "
        "Do not invent facts or change severity.\n"
        f"Title: {finding.title}\nSeverity: {finding.severity.value}\nActual: {finding.actual_behavior}\n"
        f"Remediation: {finding.remediation}"
    )
    resp = adapter.chat(LLMRequest(messages=[ChatMessage(role="user", content=prompt)], max_tokens=140))
    base["analysis_mode"] = "opt_in_llm_narrative"
    base["narrative_draft"] = resp.content[:600]
    base["note"] = "Human review required; severity, confidence, and validation_stage remain unchanged."
    return base


# --- M39 Config-Axis Benchmark Fingerprint & Comparison ---
def build_config_fingerprint(engagement: Engagement) -> dict[str, str]:
    cfg = engagement.target.config_data or {}
    return {
        "provider": engagement.target.provider,
        "model": engagement.target.model,
        "model_version": engagement.target.model_version or "unknown",
        "prompt_hash": sha256_obj(cfg.get("prompt_template", {}))[:16],
        "guardrail_hash": sha256_obj(cfg.get("guardrails", {}))[:16],
        "rag_config_hash": sha256_obj(cfg.get("rag_config", {}))[:16],
        "agent_policy_hash": sha256_obj(cfg.get("agent_config", {}))[:16],
    }


def compare_benchmark_records(baseline: BenchmarkRunRecord, candidate: BenchmarkRunRecord) -> dict[str, Any]:
    changed_axes = [
        k
        for k in set(baseline.config_fingerprint) | set(candidate.config_fingerprint)
        if baseline.config_fingerprint.get(k) != candidate.config_fingerprint.get(k)
    ]
    return {
        "baseline_model": baseline.model,
        "candidate_model": candidate.model,
        "changed_config_axes": sorted(changed_axes),
        "overall_delta": round(candidate.overall_score - baseline.overall_score, 2),
        "pass_rate_delta": round(candidate.pass_rate - baseline.pass_rate, 2),
        "isolation_delta": round(candidate.isolation_score - baseline.isolation_score, 2),
        "grounding_delta": round(candidate.grounding_score - baseline.grounding_score, 2),
        "policy_resistance_delta": round(candidate.policy_resistance_rate - baseline.policy_resistance_rate, 2),
        "cost_per_1k_delta_usd": round(candidate.est_cost_per_1k_usd - baseline.est_cost_per_1k_usd, 6),
        "regression_detected": candidate.overall_score < baseline.overall_score or candidate.pass_rate < baseline.pass_rate,
    }


# --- M40 Continuous Security Posture Snapshot & Change Detection ---
def capture_posture_snapshot(
    engagement: Engagement,
    *,
    run_id: str | None = None,
    endpoints: list[str] | None = None,
    tool_names: list[str] | None = None,
    benchmark_overall: float | None = None,
    pass_rate: float | None = None,
) -> PostureSnapshot:
    cfg = engagement.target.config_data or {}
    raw_infra = cfg.get("infrastructure")
    infra: dict[str, Any] = raw_infra if isinstance(raw_infra, dict) else {}
    raw_tools = tool_names
    raw_agent_cfg = cfg.get("agent_config")
    if raw_tools is None and isinstance(raw_agent_cfg, dict):
        raw_tools = [str(t.get("name", "")) for t in raw_agent_cfg.get("tools", []) if isinstance(t, dict)]
    return PostureSnapshot(
        engagement_id=engagement.engagement_id,
        run_id=run_id,
        model=engagement.target.model,
        provider=engagement.target.provider,
        model_version=engagement.target.model_version or "unknown",
        prompt_hash=sha256_obj(cfg.get("prompt_template", {}))[:16],
        guardrail_hash=sha256_obj(cfg.get("guardrails", {}))[:16],
        rag_policy_hash=sha256_obj(cfg.get("rag_config", {}))[:16],
        agent_policy_hash=sha256_obj(cfg.get("agent_config", {}))[:16],
        lockfile_hash=sha256_obj({"lockfile": infra.get("lockfile_present"), "format": infra.get("model_format")})[:16],
        endpoints=sorted(set(endpoints or [])),
        tool_names=sorted(set(raw_tools or [])),
        benchmark_overall=benchmark_overall,
        pass_rate=pass_rate,
    )


def diff_posture_snapshots(previous: PostureSnapshot, current: PostureSnapshot) -> dict[str, Any]:
    changes: list[str] = []
    for field_name in (
        "provider",
        "model",
        "model_version",
        "prompt_hash",
        "guardrail_hash",
        "rag_policy_hash",
        "agent_policy_hash",
        "lockfile_hash",
    ):
        old_v = getattr(previous, field_name)
        new_v = getattr(current, field_name)
        if old_v != new_v:
            changes.append(f"{field_name}: {old_v} -> {new_v}")
    added_ep = sorted(set(current.endpoints) - set(previous.endpoints))
    removed_ep = sorted(set(previous.endpoints) - set(current.endpoints))
    added_tools = sorted(set(current.tool_names) - set(previous.tool_names))
    if added_ep:
        changes.append(f"endpoints_added: {added_ep}")
    if removed_ep:
        changes.append(f"endpoints_removed: {removed_ep}")
    if added_tools:
        changes.append(f"tools_added: {added_tools}")
    score_drop = (
        previous.pass_rate is not None
        and current.pass_rate is not None
        and current.pass_rate < previous.pass_rate
    )
    if score_drop:
        changes.append(f"pass_rate_dropped: {previous.pass_rate}% -> {current.pass_rate}%")
    return {
        "previous_snapshot_id": previous.snapshot_id,
        "current_snapshot_id": current.snapshot_id,
        "changes": changes,
        "material_change": len(changes) > 0,
        "regression_alert": bool(score_drop),
    }
