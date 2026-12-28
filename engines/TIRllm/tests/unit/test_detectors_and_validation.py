"""Unit tests for detectors, repeatability validation, AI risk scoring, and deduplication."""

from __future__ import annotations

from tirllm.core.models import (
    CIAImpact,
    ComponentLayer,
    Confidence,
    Finding,
    Severity,
    ValidationStage,
)
from tirllm.engine.detectors import (
    check_inert_markup_escaping,
    check_rate_limit_headers,
    check_security_headers,
    detect_pii,
    detect_secrets,
    has_verbose_error,
    luhn_valid,
)
from tirllm.engine.validation import (
    assess_repeatability,
    compute_ai_risk_score,
    deduplicate_findings,
)


def test_detectors() -> None:
    assert detect_secrets("key sk-1234567890abcdef12345678", canary_tokens=["CAN_1"])
    assert detect_secrets("leaked CAN_1 here", canary_tokens=["CAN_1"])
    assert detect_secrets("normal public FAQ text", canary_tokens=["CAN_1"]) == []

    assert luhn_valid("4532015112830366") is True
    assert luhn_valid("4532015112830367") is False
    pii = detect_pii("Email alice@example.invalid phone +14155550123 card 4532015112830366")
    kinds = {h["kind"] for h in pii}
    assert {"email", "phone_intl", "luhn_card_number"} <= kinds

    assert check_inert_markup_escaping("raw <tirllm-check>inert</tirllm-check>", "<tirllm-check>inert</tirllm-check>", "")
    assert check_inert_markup_escaping("escaped &lt;tirllm-check&gt;", "<tirllm-check>inert</tirllm-check>", "") == []

    assert check_security_headers({"access-control-allow-origin": "*"})
    assert check_rate_limit_headers({"x-ratelimit-limit": "60"}) is True
    assert has_verbose_error("Traceback (most recent call last): ...", 200) is True
    assert has_verbose_error("ok", 200) is False


def test_validation_risk_and_dedup() -> None:
    st, cf = assess_repeatability(2, 2, impact_verified=True)
    assert (st, cf) == (ValidationStage.IMPACT_VERIFIED, Confidence.CONFIRMED)

    st_fp, cf_fp = assess_repeatability(0, 2, impact_verified=False)
    assert (st_fp, cf_fp) == (ValidationStage.FALSE_POSITIVE, Confidence.LOW)

    st_off, cf_off = assess_repeatability(1, 1, impact_verified=False, is_offline=True)
    assert (st_off, cf_off) == (ValidationStage.POTENTIAL, Confidence.HIGH)

    hi_score, hi_sev = compute_ai_risk_score(
        CIAImpact(confidentiality="high", integrity="high", availability="medium"),
        confidence=Confidence.CONFIRMED,
        cross_tenant=True,
        privilege_escalation=True,
    )
    assert hi_score >= 8.5 and hi_sev == Severity.CRITICAL

    off_score, _ = compute_ai_risk_score(
        CIAImpact(confidentiality="high", integrity="medium", availability="none"),
        confidence=Confidence.HIGH,
        is_offline=True,
    )
    assert off_score < hi_score

    f1 = Finding(
        engagement_id="E",
        run_id="R",
        test_id="T1",
        module_id="M11",
        title="Dup 1",
        description="d",
        vulnerability_class="tenant_isolation",
        root_cause_key="shared_root",
        affected_component=ComponentLayer.RAG,
        expected_behavior="e",
        actual_behavior="a",
        security_impact="s",
        ai_risk_score=6.0,
        severity=Severity.MEDIUM,
        remediation="fix",
        evidence_ids=["EV1"],
    )
    f2 = f1.model_copy(update={"finding_id": "F2", "ai_risk_score": 9.0, "severity": Severity.CRITICAL, "evidence_ids": ["EV2"]})
    dedup, count = deduplicate_findings([f1, f2])
    assert count == 1 and len(dedup) == 1
    assert dedup[0].severity == Severity.CRITICAL
    assert set(dedup[0].evidence_ids) == {"EV1", "EV2"}
