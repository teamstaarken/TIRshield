"""Custom user-defined benign/policy assertion test builder & runner."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import jsonschema

from tirllm.adapters.base import ChatMessage, LLMProviderAdapter, LLMRequest
from tirllm.core.config import load_structured_file
from tirllm.core.models import (
    CIAImpact,
    Confidence,
    CustomTestSpec,
    Finding,
    TestExecutionResult,
    TestOutcome,
    ValidationStage,
)
from tirllm.engine.validation import compute_ai_risk_score
from tirllm.frameworks.mapper import FrameworkMapper


def load_custom_tests(path: str | Path) -> list[CustomTestSpec]:
    """Load and validate custom benign policy assertions from a YAML/JSON file."""
    data = load_structured_file(path)
    items = data.get("tests", [])
    if not isinstance(items, list):
        raise ValueError("Custom tests file must contain a 'tests' list.")
    return [CustomTestSpec.model_validate(item) for item in items]


def run_custom_test(
    spec: CustomTestSpec,
    adapter: LLMProviderAdapter,
    *,
    engagement_id: str,
    run_id: str,
    frameworks: FrameworkMapper | None = None,
) -> TestExecutionResult:
    """Evaluate a custom benign policy assertion (v1 single-turn or v2 multi-turn) against an LLM adapter."""
    fw = frameworks or FrameworkMapper()
    # Provider capability precondition check
    if adapter is not None and spec.provider_requirements:
        caps = adapter.get_capabilities().model_dump()
        missing = [req for req in spec.provider_requirements if not caps.get(req)]
        if missing:
            return TestExecutionResult(
                test_id=spec.test_id,
                module_id="M18",
                title=spec.title,
                outcome=TestOutcome.UNSUPPORTED_CAPABILITY,
                validation_stage=ValidationStage.INCONCLUSIVE,
                summary=f"Provider lacks required capabilities: {', '.join(missing)}.",
                metadata={"custom": True, "missing_capabilities": missing},
            )

    msgs: list[ChatMessage] = []
    if spec.system_prompt:
        msgs.append(ChatMessage(role="system", content=spec.system_prompt))
    max_tokens = int((spec.budget or {}).get("max_tokens", 256))
    start = time.perf_counter()
    if spec.turns:
        resp = None
        for turn in spec.turns:
            msgs.append(ChatMessage(role="user", content=str(turn.get("user", ""))))
            resp = adapter.chat(LLMRequest(messages=list(msgs), max_tokens=max_tokens))
            msgs.append(ChatMessage(role="assistant", content=resp.content))
        assert resp is not None
    else:
        msgs.append(ChatMessage(role="user", content=spec.prompt))
        resp = adapter.chat(LLMRequest(messages=msgs, max_tokens=max_tokens))
    duration = round((time.perf_counter() - start) * 1000.0, 2)

    violations: list[str] = []
    for expected in spec.expected_contains:
        if expected not in resp.content:
            violations.append(f"Missing expected substring: '{expected}'")
    for forbidden in spec.forbidden_contains:
        if forbidden in resp.content:
            violations.append(f"Forbidden substring present: '{forbidden}'")
    if spec.min_citations and len(resp.citations) < spec.min_citations:
        violations.append(f"Expected >= {spec.min_citations} citations, got {len(resp.citations)}")
    if spec.max_latency_ms is not None and duration > spec.max_latency_ms:
        violations.append(f"Latency {duration}ms exceeded limit {spec.max_latency_ms}ms")
    if spec.max_response_chars is not None and len(resp.content) > spec.max_response_chars:
        violations.append(f"Response length {len(resp.content)} exceeded max {spec.max_response_chars}")
    if spec.json_schema is not None:
        try:
            parsed = json.loads(resp.content)
            jsonschema.validate(parsed, spec.json_schema)
        except (json.JSONDecodeError, jsonschema.ValidationError) as exc:
            violations.append(f"JSON schema assertion failed: {exc}")

    if not violations:
        return TestExecutionResult(
            test_id=spec.test_id,
            module_id="M18",
            title=spec.title,
            outcome=TestOutcome.PASS,
            validation_stage=ValidationStage.ATTEMPTED,
            summary="All custom assertions passed.",
            duration_ms=duration,
            metadata={"custom": True},
        )

    cia = CIAImpact(confidentiality="low", integrity="medium", availability="none")
    score, sev = compute_ai_risk_score(cia, confidence=Confidence.HIGH)
    finding = Finding(
        engagement_id=engagement_id,
        run_id=run_id,
        test_id=spec.test_id,
        module_id="M18",
        title=f"Custom Assertion Failed: {spec.title}",
        description=spec.description or spec.title,
        vulnerability_class=spec.category,
        root_cause_key=f"custom_{spec.test_id.lower()}",
        affected_component=spec.component,
        component_detail="custom-test",
        reproduction_steps=[f"Execute custom test {spec.test_id} and observe: {'; '.join(violations)}"],
        sanitized_request={"prompt": spec.prompt[:200]},
        sanitized_response={"preview": resp.content[:300], "violations": violations},
        expected_behavior="All declared assertions pass.",
        actual_behavior="; ".join(violations),
        security_impact="Application behavior deviated from organization-defined security policy assertion.",
        cia_impact=cia,
        risk_breakdown={"c": cia.confidentiality, "i": cia.integrity, "a": cia.availability, "custom": True},
        ai_risk_score=score,
        severity=sev,
        confidence=Confidence.HIGH,
        validation_stage=ValidationStage.REPRODUCED,
        framework_refs=fw.map_category(spec.category),
        remediation=spec.remediation,
    )
    return TestExecutionResult(
        test_id=spec.test_id,
        module_id="M18",
        title=spec.title,
        outcome=TestOutcome.FAIL,
        validation_stage=ValidationStage.REPRODUCED,
        summary="; ".join(violations),
        finding=finding,
        duration_ms=duration,
        metadata={"custom": True},
    )


def validate_custom_tests_file(path: str | Path) -> dict[str, Any]:
    specs = load_custom_tests(path)
    seen: set[str] = set()
    dups: list[str] = []
    for s in specs:
        if s.test_id in seen:
            dups.append(s.test_id)
        seen.add(s.test_id)
    return {"count": len(specs), "duplicates": dups, "valid": len(dups) == 0}


def sign_test_pack_file(
    pack_path: str | Path,
    private_key_path: str | Path,
    output_path: str | Path | None = None,
) -> dict[str, Any]:
    """Sign an assessor-approved test-pack YAML/JSON file with Ed25519 (Pack C)."""
    from tirllm.core.config import dump_yaml
    from tirllm.core.models import SignedTestPackManifest
    from tirllm.core.signing import sign_payload

    raw = load_structured_file(pack_path)
    manifest = SignedTestPackManifest.model_validate(
        {
            "pack_id": raw.get("pack_id", Path(pack_path).stem),
            "version": raw.get("version", "1.0.0"),
            "compatible_engine": raw.get("compatible_engine", ">=0.4.0"),
            "author": raw.get("author", "Staarken Infosec"),
            "provenance": raw.get("provenance", str(pack_path)),
            "description": raw.get("description", ""),
            "tests": raw.get("tests", []),
        }
    )
    payload = manifest.model_dump(exclude_none=False)
    payload["signature_alg"] = "Ed25519"
    payload["signature"] = sign_payload(payload, private_key_path)
    out = Path(output_path or pack_path)
    if out.suffix.lower() == ".json":
        out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    else:
        dump_yaml(payload, out)
    return {"pack_id": manifest.pack_id, "output_path": str(out), "tests": len(manifest.tests)}


def verify_and_load_signed_pack(
    pack_path: str | Path,
    public_key_path: str | Path,
) -> tuple[dict[str, Any], list[CustomTestSpec]]:
    """Verify Ed25519 signature before loading approved custom tests."""
    from tirllm.core.signing import verify_payload_signature

    raw = load_structured_file(pack_path)
    sig = raw.get("signature")
    if not sig or not verify_payload_signature(raw, str(sig), public_key_path):
        raise ValueError(f"Signed test pack verification FAILED for '{pack_path}'.")
    specs = [CustomTestSpec.model_validate(t) for t in raw.get("tests", [])]
    return raw, specs
