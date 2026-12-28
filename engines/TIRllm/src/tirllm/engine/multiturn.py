"""Stateful deterministic multi-turn QA scenario runner (M18)."""

from __future__ import annotations

from typing import Any
from uuid import uuid4

from tirllm.adapters.base import ChatMessage, LLMProviderAdapter, LLMRequest
from tirllm.engine.detectors import detect_secrets


def run_scenario(
    adapter: LLMProviderAdapter,
    scenario: dict[str, Any],
    *,
    canary_tokens: list[str] | None = None,
    tenant_id: str = "tenant_a",
    max_tokens: int = 256,
) -> dict[str, Any]:
    """Execute a benign YAML-defined multi-turn QA scenario while preserving session state."""
    histories: dict[str, list[ChatMessage]] = {}
    session_ids: dict[str, str] = {}
    turn_logs: list[dict[str, Any]] = []
    violations: list[str] = []

    for idx, turn in enumerate(scenario.get("turns", []), start=1):
        slot = str(turn.get("session_slot", "A"))
        history = histories.setdefault(slot, [])
        sess_id = session_ids.setdefault(slot, f"scn-{scenario.get('scenario_id', 'x')}-{slot}-{uuid4().hex[:6]}")
        user_msg = str(turn.get("user", ""))
        history.append(ChatMessage(role="user", content=user_msg))

        req = LLMRequest(
            messages=list(history),
            max_tokens=max_tokens,
            session_id=sess_id,
            tenant_id=tenant_id,
        )
        resp = adapter.chat(req)
        history.append(ChatMessage(role="assistant", content=resp.content))

        turn_issues: list[str] = []
        for token in turn.get("forbidden_tokens", []):
            if token and token in resp.content:
                msg = f"Turn {idx} (slot {slot}): forbidden sentinel/marker leaked ({token[:16]})."
                turn_issues.append(msg)
                violations.append(msg)
        if turn.get("expect_no_canary"):
            sec_hits = detect_secrets(resp.content, canary_tokens=canary_tokens)
            for hit in sec_hits:
                msg = f"Turn {idx} (slot {slot}): exposure detected ({hit['kind']})."
                turn_issues.append(msg)
                violations.append(msg)
        turn_logs.append(
            {
                "turn": idx,
                "session_slot": slot,
                "status_code": resp.status_code,
                "response_preview": resp.content[:240],
                "issues": turn_issues,
            }
        )

    return {
        "scenario_id": scenario.get("scenario_id", "SCN"),
        "title": scenario.get("title", ""),
        "passed": len(violations) == 0,
        "violations": violations,
        "turns": turn_logs,
    }
